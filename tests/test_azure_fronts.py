"""Azure exposure through public fronts and under security admin rules (Phase 1, the Azure
GA hunt's exposure residuals; engine/azure_graph.py).

A workload is reachable from the internet through its own public IP, or through a public
front that forwards to it:

  * a load balancer: a load-balancing rule on a backend pool the interface is in, or an
    inbound NAT rule bound to it, from a PUBLIC frontend. The rule's backend port is what
    arrives, and the interface's NSGs must admit it from the internet (a Standard load
    balancer, like a Standard public IP, admits nothing with no NSG; a Basic one does);
  * an application gateway: a public listener whose routing rule (basic or path-based)
    sends to a backend pool the interface is in. The gateway's instances forward from
    inside the virtual network, so the NSGs are judged for that source, and Azure's
    default AllowVnetInBound admits what no rule denies.

Where an Azure Virtual Network Manager security admin configuration applies to the
interface's virtual network, its rules run before the NSGs and can allow or deny on their
own; they are not evaluated rule by rule yet, so the verdict is undetermined (a WARN where
a path would follow), never a decided PASS or FAIL.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_checks as Chk, azure_graph as G                 # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402

AGW_SUBNET = F.subnet_id("vnet-app", "agw")


def _rule(name, priority, *, port="22", source="*", access="Allow"):
    r = F.rule(name, port=port, source=source, access=access)
    r["properties"]["priority"] = priority
    return r


def _nic(name="nic-web", vm="vm-web", *, pip=None, nsg="nsg-x", subnet=None, **cfg):
    props_cfg = {"subnet": {"id": subnet or F.subnet_id("vnet-app", "web")},
                 "privateIPAddress": "10.0.1.4", **cfg}
    if pip:
        props_cfg["publicIPAddress"] = {"id": F.rid(F.PIP_T, pip)}
    props = {"ipConfigurations": [{"name": "ipconfig1", "properties": props_cfg}],
             "virtualMachine": {"id": F.rid(F.VM_T, vm)}}
    if nsg:
        props["networkSecurityGroup"] = {"id": F.rid(F.NSG_T, nsg)}
    return F._row(F.NIC_T, name, properties=props)


def _pool(lb="lb-web", pool="pool"):
    return [{"id": F.lb_id(lb, "backendAddressPools", pool)}]


def _estate(*, nics, rules=(_rule("ssh", 100),), lbs=(), agws=(), admin=(), roles=(F.OWNER,),
            vms=None, vnets=None, pips=None):
    e = F.exposed_estate()
    e["vm"] = vms or [F.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = list(nics)
    e["nsg"] = list(e["nsg"]) + [F.nsg("nsg-x", *rules)]
    e["role_assignments"] = [F.role_assignment("pid-web", r, name=f"a{i}")
                             for i, r in enumerate(roles)]
    e["load_balancer"] = list(lbs)
    e["app_gateway"] = list(agws)
    e["security_admin"] = list(admin)
    if pips is not None:
        e["public_ip"] = list(e["public_ip"]) + list(pips)
    if vnets is not None:
        e["vnet"] = vnets
    return e


def _analyze(estate, **rg):
    return G.analyze(I.collect(F.FakeResourceGraph(estate, **rg), F.SCOPE))


def _rows(a, check):
    return [r for r in a.rows if r[1] == check]


def _status(a, check):
    return [r[0] for r in _rows(a, check)]


LB = F.load_balancer("lb-web", rules=[("fe", "pool", "Tcp", 443, 8443)])
PIP_LB = F.public_ip("pip-lb", "Standard")


# ── load balancers ───────────────────────────────────────────────────────────
def test_a_public_load_balancer_rule_exposes_its_backend_on_the_backend_port():
    a = _analyze(_estate(nics=[_nic(loadBalancerBackendAddressPools=_pool())],
                         rules=[_rule("app", 100, port="8443")], lbs=[LB], pips=[PIP_LB]))
    (row,) = _rows(a, "AZ-PATH-01")
    assert row[0] == "FAIL" and "tcp/8443 through load balancer lb-web" in row[3]
    lb = F.rid(F.LB_T, "lb-web").lower()
    assert a.graph.node(lb)["kind"] == "AzureLoadBalancer"
    assert any(e["dst"] == lb for e in a.graph.edges("EXPOSED_TO"))
    (t,) = a.graph.out_edges(lb, {"TARGETS"})
    assert t["dst"].endswith("/nic-web") and t["props"]["ports"] == "tcp/8443"


def test_the_backends_nsg_must_admit_the_port_the_load_balancer_forwards():
    a = _analyze(_estate(nics=[_nic(loadBalancerBackendAddressPools=_pool())],
                         rules=[_rule("ssh", 100, port="22")], lbs=[LB], pips=[PIP_LB]))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


def test_an_internal_load_balancer_exposes_nothing():
    lb = F.load_balancer("lb-web", frontends={"fe": None},
                         rules=[("fe", "pool", "Tcp", 443, 8443)])
    a = _analyze(_estate(nics=[_nic(loadBalancerBackendAddressPools=_pool())],
                         rules=[_rule("app", 100, port="8443")], lbs=[lb]))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


@pytest.mark.parametrize("sku, want", [("Standard", "PASS"), ("Basic", "FAIL"), ("", "WARN")])
def test_with_no_nsg_a_standard_load_balancer_admits_nothing_and_a_basic_one_forwards(sku, want):
    lb = F.load_balancer("lb-web", sku=sku, rules=[("fe", "pool", "Tcp", 443, 8443)])
    a = _analyze(_estate(nics=[_nic(nsg=None, loadBalancerBackendAddressPools=_pool())],
                         lbs=[lb], pips=[PIP_LB]))
    assert _status(a, "AZ-PATH-01") == [want]


def test_an_inbound_nat_rule_exposes_the_one_interface_it_is_bound_to():
    lb = F.load_balancer("lb-web", pools=(), nats=[("ssh-nat", "fe", "Tcp", 50022, 22)])
    a = _analyze(_estate(nics=[_nic(loadBalancerInboundNatRules=[
        {"id": F.lb_id("lb-web", "inboundNatRules", "ssh-nat")}])], lbs=[lb], pips=[PIP_LB]))
    (row,) = _rows(a, "AZ-PATH-01")
    assert row[0] == "FAIL" and "tcp/22 through load balancer" in row[3]


def test_ha_ports_forward_every_port():
    lb = F.load_balancer("lb-web", rules=[("fe", "pool", "All", 0, 0)])
    a = _analyze(_estate(nics=[_nic(loadBalancerBackendAddressPools=_pool())],
                         lbs=[lb], pips=[PIP_LB]))
    assert _status(a, "AZ-PATH-01") == ["FAIL"]


def test_a_load_balancer_that_could_not_be_read_is_undetermined_not_clean():
    a = _analyze(_estate(nics=[_nic(loadBalancerBackendAddressPools=_pool())],
                         lbs=[LB], pips=[PIP_LB]), deny={"load_balancer"})
    assert _status(a, "AZ-PATH-01") == ["WARN"]


def test_one_front_shared_by_many_workloads_is_their_choke_point():
    vms = [F.vm(f"vm-{i}", nics=[f"nic-{i}"], principal="pid-web") for i in range(3)]
    nics = [_nic(f"nic-{i}", f"vm-{i}", loadBalancerBackendAddressPools=_pool())
            for i in range(3)]
    a = _analyze(_estate(nics=nics, vms=vms, rules=[_rule("app", 100, port="8443")],
                         lbs=[LB], pips=[PIP_LB]))
    assert len({r[2] for r in _rows(a, "AZ-PATH-01") if r[0] == "FAIL"}) == 3
    assert F.rid(F.LB_T, "lb-web").lower() in {c.node_id for c in a.chokes}


# ── application gateways ─────────────────────────────────────────────────────
def _agw_estate(*, rules=(), public=True, vnets=None):
    agw = F.app_gateway("agw-web", public=public, port=8080, gateway_subnet=AGW_SUBNET)
    nic = _nic(applicationGatewayBackendAddressPools=[
        {"id": F.agw_id("agw-web", "backendAddressPools", "pool")}])
    vnets = vnets or [F._row(F.VNET_T, "vnet-app", properties={"subnets": [
        {"id": F.subnet_id("vnet-app", "web"), "name": "web",
         "properties": {"addressPrefix": "10.0.1.0/24"}},
        {"id": AGW_SUBNET, "name": "agw", "properties": {"addressPrefix": "10.0.2.0/24"}},
        {"id": F.subnet_id("vnet-app", "data"), "name": "data",
         "properties": {"networkSecurityGroup": {"id": F.rid(F.NSG_T, "nsg-ok")}}}]})]
    return _estate(nics=[nic], rules=rules, agws=[agw], vnets=vnets)


def test_a_public_application_gateway_listener_exposes_its_backend():
    """Only internet-sourced rules are custom here, so Azure's default AllowVnetInBound
    admits the gateway's forwarded request to the backend port."""
    a = _analyze(_agw_estate(rules=[_rule("no-internet", 100, port="*", source="Internet",
                                          access="Deny")]))
    (row,) = _rows(a, "AZ-PATH-01")
    assert row[0] == "FAIL" and "tcp/8080 through application gateway agw-web" in row[3]


@pytest.mark.parametrize("source, want", [
    ("VirtualNetwork", "PASS"), ("10.0.2.0/24", "PASS"), ("10.0.0.0/16", "PASS"),
    ("10.9.0.0/16", "FAIL"),           # a CIDR that does not hold the gateway's subnet
])
def test_a_backend_nsg_that_denies_the_gateways_subnet_closes_it(source, want):
    a = _analyze(_agw_estate(rules=[_rule("no-agw", 100, port="8080", source=source,
                                          access="Deny")]))
    assert _status(a, "AZ-PATH-01") == [want]


def test_a_private_application_gateway_exposes_nothing():
    assert _status(_analyze(_agw_estate(public=False)), "AZ-PATH-01") == ["PASS"]


def test_an_application_gateway_that_could_not_be_read_is_undetermined():
    a = _analyze(_agw_estate(), deny={"app_gateway"})
    assert _status(a, "AZ-PATH-01") == ["WARN"]


# ── Azure Virtual Network Manager ────────────────────────────────────────────
@pytest.mark.parametrize("rules", [[_rule("ssh", 100)],
                                   [_rule("deny", 100, port="*", access="Deny")]])
def test_security_admin_rules_make_the_verdict_undetermined_either_way(rules):
    """An Always Allow admin rule bypasses the NSGs and a Deny ends evaluation before
    them, so neither an open nor a closed NSG decides; the path is a WARN, not a FAIL
    or a PASS."""
    a = _analyze(_estate(nics=[_nic(pip="pip-std")], rules=rules,
                         admin=[F.security_admin("vnet-app")]))
    (row,) = _rows(a, "AZ-PATH-01")
    assert row[0] == "WARN" and "security-admin-rules" in row[3]


def test_security_admin_rules_on_an_unprivileged_workload_raise_nothing():
    a = _analyze(_estate(nics=[_nic(pip="pip-std")], roles=(F.READER,),
                         admin=[F.security_admin("vnet-app")]))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


def test_an_unread_admin_rule_table_is_a_named_gap_and_the_nsgs_still_decide():
    snap = I.collect(F.FakeResourceGraph(_estate(nics=[_nic(pip="pip-std")]),
                                         deny={"security_admin"}), F.SCOPE)
    scan = Chk.evaluate(snap)
    assert "security_admin" in scan._coverage.not_enumerable and not scan._coverage.complete
    assert ("AZ-PATH-01", "FAIL") in {(r.check_id, r.status) for r in scan.results}


def test_a_query_this_clouds_resource_graph_cannot_run_is_that_familys_gap():
    """networkresources may not exist in every cloud; a rejected query costs its family
    only, never the scan."""
    from engine.cnapp_collect import ReadUnavailable

    class Rejecting(F.FakeResourceGraph):
        def query(self, kql, skip_token=None):
            if "networkresources" in kql:
                raise ReadUnavailable("Resource Graph rejected the query (BadRequest)")
            return super().query(kql, skip_token)
    snap = I.collect(Rejecting(F.exposed_estate()), F.SCOPE)
    assert "security_admin" in snap.gaps and "nic" not in snap.gaps
