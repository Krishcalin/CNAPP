"""GCP network checks: VPC networks, firewall rules, subnet logging, Cloud DNS, the
TLS policy on external load balancers and Cloud Armor.

Read from Cloud Asset Inventory: ``networks``, ``firewalls``, ``firewall_policies``,
``subnetworks``, ``routers``, ``forwarding_rules``, ``url_maps``, ``dns_zones``,
``dns_policies``, ``ssl_policies``, ``target_https_proxies``, ``target_ssl_proxies``,
``backend_services``, ``security_policies``, ``addresses``.

A firewall rule is judged on its own fields: direction INGRESS, a source range that covers
the internet, an allowed entry that reaches the port, not disabled. Whether a VM actually
carries the rule's target tag or service account is the exposure engine's job (a later
slice); here the rule itself is the finding, because the rule is what an operator fixes.
"""
from __future__ import annotations

from typing import Tuple

from engine import gcp_common as G
from engine import gcp_dns
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-NETWORK"

SENSITIVE_PORTS = {
    22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 20: "FTP-data", 25: "SMTP",
    110: "POP3", 143: "IMAP", 445: "SMB", 135: "MS-RPC", 139: "NetBIOS", 1433: "MSSQL",
    1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached", 2375: "Docker",
    2376: "Docker-TLS", 5601: "Kibana", 8080: "HTTP-alt", 9000: "SonarQube/PHP-FPM",
    4333: "mSQL", 7001: "Cassandra/WebLogic", 9092: "Kafka", 2379: "etcd",
    10250: "kubelet", 6443: "Kubernetes-API", 161: "SNMP", 389: "LDAP", 636: "LDAPS",
    1434: "MSSQL-browser", 3000: "Grafana/dev", 8000: "dev-HTTP", 8443: "HTTPS-alt",
}

# The per-port matrices the vendors ship (CloudSploit 30+ rules, Steampipe 25, Prisma 15,
# Terrascan 62 ports x 3 exposures, Defender 19, Google's SHA FIREWALL_SCANNER) collapse
# into one table (``SENSITIVE_PORTS``, the GCP-NET-06 rollup) plus the families below,
# which several vendors treat as a control of their own and which carry a different
# severity and a different fix. A rule is judged by every family it reaches.
DATABASE_PORTS = {
    1433: "MSSQL", 1434: "MSSQL-browser", 1521: "Oracle", 1522: "Oracle", 2382: "SSAS",
    2383: "SSAS", 2483: "Oracle-TNS", 2484: "Oracle-TNS-TLS", 3306: "MySQL",
    5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 7000: "Cassandra-internode",
    7001: "Cassandra-TLS", 7199: "Cassandra-JMX", 7474: "Neo4j-HTTP", 7687: "Neo4j-Bolt",
    8086: "InfluxDB", 9042: "Cassandra-CQL", 9160: "Cassandra-Thrift", 9200: "Elasticsearch",
    9300: "Elasticsearch-transport", 11211: "memcached", 11214: "memcached-TLS",
    11215: "memcached-TLS", 26257: "CockroachDB", 27017: "MongoDB", 27018: "MongoDB-shard",
    27019: "MongoDB-config",
}
REMOTE_ADMIN_PORTS = {
    23: "Telnet", 161: "SNMP", 512: "rexec", 513: "rlogin", 514: "rsh", 4505: "Salt",
    4506: "Salt", 5500: "VNC-listener", 5800: "VNC-HTTP", 5900: "VNC", 5901: "VNC",
    5985: "WinRM", 5986: "WinRM-TLS", 8140: "Puppet", 10000: "Webmin",
}
KUBERNETES_PORTS = {
    2379: "etcd-client", 2380: "etcd-peer", 6443: "kube-apiserver", 10250: "kubelet",
    10255: "kubelet-readonly", 10256: "kube-proxy", 10257: "kube-controller-manager",
    10259: "kube-scheduler",
}
CONTAINER_PORTS = {2375: "Docker", 2376: "Docker-TLS", 2377: "Docker-Swarm",
                   4243: "Docker-alt", 5000: "Docker-registry"}
MAIL_DNS_PORTS = {25: "SMTP", 53: "DNS", 110: "POP3", 143: "IMAP", 465: "SMTPS",
                  587: "SMTP-submission", 993: "IMAPS", 995: "POP3S"}
WINDOWS_DIRECTORY_PORTS = {
    88: "Kerberos", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN",
    389: "LDAP", 445: "SMB", 636: "LDAPS", 3268: "Global-Catalog", 3269: "Global-Catalog-TLS",
}
ADMIN_CONSOLE_PORTS = {
    1099: "Java-RMI", 2181: "ZooKeeper", 3000: "Grafana/dev", 4848: "GlassFish",
    5601: "Kibana", 5672: "AMQP", 8000: "dev-HTTP", 8005: "Tomcat-shutdown", 8009: "AJP",
    8020: "HDFS-NameNode", 8080: "HTTP-alt", 8081: "HTTP-alt", 8088: "YARN",
    8161: "ActiveMQ-console", 8443: "HTTPS-alt", 8888: "Jupyter/admin",
    9000: "SonarQube/PHP-FPM", 9090: "Prometheus/admin", 9990: "WildFly",
    15672: "RabbitMQ-console", 50070: "HDFS-WebUI", 61616: "ActiveMQ", 61620: "OpsCenter",
    61621: "OpsCenter",
}
_FILE_SHARING_PORTS = {69: "TFTP", 111: "rpcbind", 2049: "NFS", 3020: "CIFS"}
PORT_FAMILIES = {
    "database": DATABASE_PORTS, "remote-admin": REMOTE_ADMIN_PORTS,
    "kubernetes": KUBERNETES_PORTS, "container": CONTAINER_PORTS,
    "mail-dns": MAIL_DNS_PORTS, "windows-directory": WINDOWS_DIRECTORY_PORTS,
    "admin-console": ADMIN_CONSOLE_PORTS, "file-sharing": _FILE_SHARING_PORTS,
}
for _fam in PORT_FAMILIES.values():
    for _p, _label in _fam.items():
        SENSITIVE_PORTS.setdefault(_p, _label)

#: The four rules Google creates with the default network (CIS 3.1; ScoutSuite, Steampipe,
#: Prisma judge them by name). ``default-allow-internal`` is all protocols from 10.128.0.0/9.
DEFAULT_RULE_NAMES = ("default-allow-ssh", "default-allow-rdp", "default-allow-icmp",
                      "default-allow-internal")

#: CIS GCP 3.11: the cipher suites a CUSTOM SSL policy may enable that have no forward
#: secrecy (RSA key exchange) or use 3DES. Google's MODERN/RESTRICTED profiles exclude them.
WEAK_TLS_FEATURES = ("TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384",
                     "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
                     "TLS_RSA_WITH_3DES_EDE_CBC_SHA")

#: Cloud Armor's lowest-priority rule, the policy's default action.
ARMOR_DEFAULT_PRIORITY = 2147483647

_D = [
    G.define("GCP-NET-01", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud compute networks delete default",
             "The project still has the default VPC network. It is created with the four "
             "default-allow firewall rules (ICMP, RDP and SSH from the whole internet, and "
             "everything internal) and auto-mode subnets in every region. Nobody planned any "
             "of it. Workloads are placed in it by mistake because it is the default in every "
             "console and template. They then get its open rules. Google's own secure-by-"
             "default organizations do not create it.",
             "Workloads placed in the project by default get SSH and RDP rules open to the internet.",
             ("Confirm nothing runs in the default network: gcloud compute instances list "
              "--filter='networkInterfaces.network ~ default'.",
              "Delete it: gcloud compute networks delete default (its firewall rules are deleted with it).",
              "Enforce the organization policy compute.skipDefaultNetworkCreation."),
             "networks", "list VPC networks"),
    G.define("GCP-NET-02", SECTION, "LOW", G.CONFIG,
             "gcloud compute networks create <NETWORK> --subnet-mode=custom",
             "The network is a legacy network (no subnets, one global range) or an auto-mode "
             "network. A legacy network cannot use subnets, firewall rule targeting by "
             "service account, Private Google Access, VPC flow logs or VPC peering. Google "
             "has deprecated it. An auto-mode network creates a subnet in every region, "
             "used or not. Its ranges overlap across projects, and that blocks peering "
             "later. Only in a custom-mode network does the organization decide the "
             "address plan.",
             "The network cannot use the controls that the other checks depend on.",
             ("Create a custom-mode network with the subnets actually needed: gcloud compute "
              "networks create <NETWORK> --subnet-mode=custom.",
              "Migrate workloads, or convert auto-mode to custom: gcloud compute networks "
              "update <NETWORK> --switch-to-custom-subnet-mode.",
              "Delete the legacy network once empty."),
             "networks", "list VPC networks"),
    G.define("GCP-NET-03", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<CORPORATE_CIDR>",
             "An enabled ingress firewall rule allows TCP 22 (SSH) from a source range that "
             "covers the whole internet. Anyone on the internet can then try to guess the "
             "password or key of every instance the rule targets. Google's threat reports "
             "say, year after year, that weak or missing credentials on exposed services are "
             "the most common way attackers first get into GCP. SSH should reach a VM "
             "through IAP TCP forwarding (source 35.235.240.0/20) or a bastion, never from "
             "0.0.0.0/0.",
             "Anyone on the internet can run SSH brute-force attacks on every targeted instance.",
             ("Replace the source range with IAP's: gcloud compute firewall-rules update <RULE> "
              "--source-ranges=35.235.240.0/20, and connect with gcloud compute ssh --tunnel-through-iap.",
              "Or restrict it to the corporate egress ranges.",
              "Review the targeted instances' auth logs for brute-force attempts while the "
              "rule was open."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-04", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=35.235.240.0/20",
             "An enabled ingress firewall rule allows TCP 3389 (RDP) from a source range that "
             "covers the whole internet. Ransomware attackers choose internet-exposed RDP "
             "first. Credential stuffing against it is automated. One weak local "
             "administrator password means a domain or project compromise. Windows VMs "
             "should be reached through IAP TCP forwarding or a bastion, never from "
             "0.0.0.0/0.",
             "Anyone on the internet can run RDP brute-force attacks on every targeted Windows instance.",
             ("Replace the source range with IAP's: gcloud compute firewall-rules update <RULE> "
              "--source-ranges=35.235.240.0/20, and connect through IAP.",
              "Or restrict it to the corporate egress ranges.",
              "Review the targeted instances' security event logs for failed logons."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-05", SECTION, "CRITICAL", G.NETWORK,
             "gcloud compute firewall-rules delete <RULE>",
             "An enabled ingress firewall rule allows every protocol and port (or all TCP/UDP "
             "ports) from a source range that covers the whole internet. Anyone can reach "
             "everything the targeted instances run: databases bound to 0.0.0.0, debug "
             "ports, management consoles and all other services. This kind of rule is "
             "behind the cryptomining intrusions that make up most GCP compromises in "
             "Google's reports. In those, a scanner finds an exposed service with a weak or "
             "missing credential within minutes.",
             "Every service on every targeted instance is reachable from the internet.",
             ("Delete the rule, or narrow it to the specific ports and sources needed: gcloud "
              "compute firewall-rules update <RULE> --allow=tcp:443 --source-ranges=<CIDR>.",
              "Enable firewall rule logging on what remains and review the hit counts.",
              "Review the targeted instances for compromise (unexpected processes, cryptominers, "
              "new users)."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-06", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<INTERNAL_CIDR>",
             "An enabled ingress firewall rule allows a sensitive service port (a database, "
             "cache, message broker, remote console or container/Kubernetes management port) "
             "from a source range that covers the whole internet. These services were "
             "designed for a trusted network. Most come with no authentication or with a "
             "default credential. Automated scanners compromise an internet-exposed Redis, "
             "MongoDB, Elasticsearch or Docker daemon within hours of it appearing.",
             "An internal service on every targeted instance is reachable from the internet.",
             ("Restrict the source to the subnets or ranges of the clients: gcloud compute "
              "firewall-rules update <RULE> --source-ranges=<INTERNAL_CIDR>.",
              "Where internet reach is really required, put the service behind a load "
              "balancer with Cloud Armor and authentication.",
              "Check the service's own authentication and its logs for unknown clients."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-07", SECTION, "LOW", G.LOGGING,
             "gcloud compute firewall-rules update <RULE> --enable-logging",
             "The firewall rule has logging disabled. Firewall rule logging is the only "
             "record of which connections a rule really allowed or refused, by source, "
             "destination and port. Without it an investigation cannot say whether an "
             "attacker's traffic reached a VM. Narrowing a rule that is too broad also "
             "becomes a guess. Logs cost money per connection, so the recommendation is to "
             "enable it on the rules that allow sensitive or broad traffic.",
             "There is no record of allowed and refused connections.",
             ("Enable logging: gcloud compute firewall-rules update <RULE> --enable-logging "
              "--logging-metadata=include-all.",
              "Route the logs to the organization's log sink (Cloud Logging, SIEM).",
              "Use the hit counts to narrow broad rules."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-08", SECTION, "LOW", G.LOGGING,
             "gcloud compute networks subnets update <SUBNET> --region=<REGION> "
             "--enable-flow-logs",
             "VPC Flow Logs are disabled on the subnet. Flow logs record which address "
             "talked to which, when and how much, for every VM in the subnet. An "
             "investigation uses them to find how far a compromise went. Network "
             "micro-segmentation is also built from them. Without them nobody can see "
             "lateral movement inside the VPC, and the first evidence of a breach is the "
             "damage the attacker does. Sampling and aggregation keep the cost limited.",
             "There is no record of traffic inside the subnet.",
             ("Enable flow logs with sampling: gcloud compute networks subnets update <SUBNET> "
              "--region=<REGION> --enable-flow-logs --logging-flow-sampling=0.5 "
              "--logging-aggregation-interval=interval-10-min.",
              "Export them to the organization's log sink.",
              "Start with the subnets that hold production or regulated workloads."),
             "subnetworks", "list subnetworks"),
    G.define("GCP-NET-09", SECTION, "LOW", G.BOUNDARY,
             "gcloud compute networks subnets update <SUBNET> --region=<REGION> "
             "--enable-private-ip-google-access",
             "Private Google Access is off on the subnet. A VM without a public address "
             "then cannot reach Google APIs (Cloud Storage, BigQuery, Logging) at all. The "
             "usual fix is to give it a public address or route it through NAT to the "
             "internet. Private Google Access lets private VMs reach Google APIs over "
             "Google's network. Removing public addresses (GCP-VM-08) and restricting "
             "egress both depend on it.",
             "Teams tend to give private workloads public addresses so they can reach Google APIs.",
             ("Enable it: gcloud compute networks subnets update <SUBNET> --region=<REGION> "
              "--enable-private-ip-google-access.",
              "Pair it with Private Service Connect or restricted.googleapis.com DNS where VPC "
              "Service Controls are in use.",
              "Remove public addresses and internet routes that only existed for API access."),
             "subnetworks", "list subnetworks"),
    G.define("GCP-NET-10", SECTION, "MEDIUM", G.DNS,
             "gcloud dns managed-zones update <ZONE> --dnssec-state=on",
             "DNSSEC is not enabled on the public Cloud DNS zone. Without it resolvers cannot "
             "verify that the records they receive for the organization's domain are the "
             "ones it published. A cache-poisoning or on-path attacker can then send the "
             "domain's users to a server the attacker controls, intercept mail, and get "
             "certificates by passing domain validation. DNSSEC signs the zone so a forged "
             "answer is rejected.",
             "The domain's records can be forged to users and certificate authorities.",
             ("Enable DNSSEC: gcloud dns managed-zones update <ZONE> --dnssec-state=on.",
              "Publish the DS record at the registrar (gcloud dns dns-keys list shows it).",
              "Verify with a DNSSEC debugger before and after."),
             "dns_zones", "list Cloud DNS zones"),
    G.define("GCP-NET-11", SECTION, "MEDIUM", G.DNS,
             "gcloud dns managed-zones update <ZONE> --ksk-algorithm=rsasha256 "
             "--zsk-algorithm=rsasha256",
             "The DNSSEC key-signing or zone-signing key uses RSASHA1, which relies on SHA-1. "
             "SHA-1 collisions are practical. When a resolver treats a signature algorithm "
             "as insecure, the zone gets none of DNSSEC's protection but still looks signed. "
             "RSASHA256 or ECDSAP256SHA256 are the current algorithms.",
             "The zone's DNSSEC signatures do not protect it.",
             ("Rotate to a modern algorithm: gcloud dns managed-zones update <ZONE> "
              "--ksk-algorithm=rsasha256 --ksk-key-length=2048 --zsk-algorithm=rsasha256 "
              "--zsk-key-length=1024 (DNSSEC must be off to change algorithms).",
              "Re-enable DNSSEC and update the DS record at the registrar.",
              "Verify the chain validates."),
             "dns_zones", "list Cloud DNS zones"),
    G.define("GCP-NET-12", SECTION, "LOW", G.LOGGING,
             "gcloud dns policies update <POLICY> --enable-logging --networks=<NETWORK>",
             "Cloud DNS query logging is not enabled for the VPC network (no DNS policy with "
             "logging). DNS queries are the earliest and cheapest sign of a compromise. "
             "Command-and-control domains, DNS tunnelling and lookups of newly registered "
             "domains all appear there first. Without the logs that sign is lost, and a "
             "beaconing host (one that calls out to an attacker) is found only by what it "
             "does later.",
             "DNS-based indicators of compromise are not recorded.",
             ("Create or update a DNS policy with logging for the network: gcloud dns "
              "policies create <POLICY> --enable-logging --networks=<NETWORK>.",
              "Route the logs to the SIEM and alert on known-bad domains.",
              "Apply to every VPC network that carries workloads."),
             "networks", "list VPC networks"),
    G.define("GCP-NET-13", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud compute ssl-policies create <POLICY> --profile=MODERN --min-tls-version=1.2 "
             "&& gcloud compute target-https-proxies update <PROXY> --ssl-policy=<POLICY>",
             "The external HTTPS or SSL proxy load balancer uses the default SSL policy, or a "
             "policy whose minimum TLS version is below 1.2 or whose profile is COMPATIBLE. "
             "The default allows TLS 1.0 and 1.1 and their weak cipher suites. Downgrade "
             "and padding-oracle attacks exploit these, and PCI DSS has prohibited them "
             "since 2018. The load balancer terminates TLS for every backend behind it, so "
             "one policy decides the transport security of all of them.",
             "Clients can negotiate deprecated TLS versions and weak ciphers to the load balancer.",
             ("Create a policy: gcloud compute ssl-policies create <POLICY> --profile=MODERN "
              "--min-tls-version=1.2 (or RESTRICTED).",
              "Attach it: gcloud compute target-https-proxies update <PROXY> --ssl-policy=<POLICY> "
              "(and target-ssl-proxies).",
              "Test with an external scanner that TLS 1.0/1.1 are refused."),
             "target_https_proxies", "list HTTPS proxies"),
    G.define("GCP-NET-14", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud compute ssl-policies update <POLICY> --min-tls-version=1.2 --profile=MODERN",
             "The SSL policy allows TLS below 1.2 or uses the COMPATIBLE profile. Any load "
             "balancer attached to it accepts deprecated protocol versions and weak cipher "
             "suites. The policy is the single place to fix this for every proxy that "
             "references it.",
             "Load balancers using this policy accept deprecated TLS.",
             ("Update the policy: gcloud compute ssl-policies update <POLICY> "
              "--min-tls-version=1.2 --profile=MODERN.",
              "Where a legacy client requires 1.0/1.1, give it its own policy and proxy and "
              "plan its retirement.",
              "Re-run the scan."),
             "ssl_policies", "list SSL policies"),
    G.define("GCP-NET-15", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute backend-services update <BACKEND> --global "
             "--security-policy=<ARMOR_POLICY>",
             "An external load balancer's backend service has no Cloud Armor security policy. "
             "Cloud Armor is where volumetric and application-layer DDoS protection, the "
             "preconfigured WAF rules (OWASP CRS: SQL injection, XSS, RCE, LFI), geo and "
             "IP-range controls and rate limiting are applied to an external application. "
             "Without a policy the backends receive every request the internet sends, and the "
             "only protection is the application's own.",
             "Internet-facing backends have no WAF, rate limit or DDoS filtering.",
             ("Create a policy with the preconfigured WAF rules: gcloud compute "
              "security-policies create <ARMOR_POLICY> and add rules.",
              "Attach it: gcloud compute backend-services update <BACKEND> --global "
              "--security-policy=<ARMOR_POLICY>.",
              "Start in preview mode, review the logs, then enforce."),
             "backend_services", "list backend services"),
    G.define("GCP-NET-16", SECTION, "LOW", G.MONITOR,
             "gcloud compute security-policies update <POLICY> --enable-layer7-ddos-defense",
             "The Cloud Armor security policy does not have Adaptive Protection (layer-7 DDoS "
             "defence) enabled. Adaptive Protection learns the application's normal traffic "
             "and alerts on, or blocks, an attack that a static rate limit would miss, "
             "including distributed low-rate floods. Without it the policy's rules cover "
             "only the attacks someone expected when the rules were written.",
             "Application-layer DDoS attacks are detected only if a static rule was written for them.",
             ("Enable it: gcloud compute security-policies update <POLICY> "
              "--enable-layer7-ddos-defense.",
              "Route its alerts to the on-call channel.",
              "Review suggested rules and apply the ones that fit."),
             "security_policies", "list Cloud Armor policies"),
    G.define("GCP-NET-17", SECTION, "LOW", G.INVENTORY,
             "gcloud compute addresses delete <ADDRESS> --region=<REGION>",
             "A reserved external IP address is not in use (status RESERVED). An unused "
             "public address costs money every hour. More important, the organization owns "
             "it and nothing is watching it. When it is later attached to a test VM, every "
             "DNS record and allow-list that still points at it then applies to that VM. "
             "Reserved addresses should exist for the resources that need a stable address, "
             "and be released when those are gone.",
             "An owned public address exists that nothing uses and nothing watches.",
             ("List unused addresses: gcloud compute addresses list --filter='status=RESERVED'.",
              "Release them: gcloud compute addresses delete <ADDRESS> --region=<REGION>.",
              "Remove DNS records that pointed at them."),
             "addresses", "list external addresses"),
    # ── firewall rules, continued ───────────────────────────────────────────
    G.define("GCP-NET-18", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --target-tags=<TAG>",
             "An enabled ingress firewall rule admits a source range covering the whole "
             "internet and names no target (no targetTags and no targetServiceAccounts), so "
             "it applies to EVERY instance in the VPC network, including ones created later "
             "by someone who never saw the rule. A rule written to expose one web tier "
             "also exposes the database and bastion tiers on the same network, without any "
             "warning, on the day they are created. The exposure engine cannot even limit "
             "the rule to a set of instances, because the rule names none.",
             "Every current and future instance in the network gets the internet-facing rule.",
             ("Add a target so the rule reaches only the intended instances: gcloud compute "
              "firewall-rules update <RULE> --target-tags=<TAG> (or --target-service-accounts).",
              "Tag the instances that should receive the traffic and confirm the others no "
              "longer match: gcloud compute instances list --filter='tags.items=<TAG>'.",
              "Review the rule's hit logs (GCP-NET-07) for instances that were reached by "
              "accident."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-19", SECTION, "LOW", G.BOUNDARY,
             "gcloud compute firewall-rules update <RULE> --destination-ranges=<CIDR> "
             "--rules=tcp:443",
             "An enabled egress firewall rule allows every protocol and port (or every TCP/UDP "
             "port) to a destination range covering the whole internet. The implied egress "
             "rule already allows this, so an explicit allow-all egress rule exists only to "
             "override a lower-priority egress deny. It opens outbound traffic again after "
             "someone blocked it. A VM that can reach any host on any port exfiltrates data, "
             "downloads second-stage payloads and contacts command-and-control with no "
             "limit. This is why restricting egress is the control that keeps a "
             "compromised VM contained.",
             "Compromised instances can exfiltrate data and reach any command-and-control host.",
             ("Narrow the rule to the destinations and ports the workload needs: gcloud compute "
              "firewall-rules update <RULE> --destination-ranges=<CIDR> --rules=tcp:443.",
              "Add a lower-priority egress deny to the internet (GCP-NET-43) and route Google "
              "API traffic through Private Google Access.",
              "Enable logging on the egress rules and review which destinations are actually "
              "used before restricting further."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-20", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute firewall-rules delete default-allow-ssh default-allow-rdp "
             "default-allow-icmp default-allow-internal",
             "One of the four firewall rules Google creates with the default network "
             "(default-allow-ssh, default-allow-rdp, default-allow-icmp, default-allow-internal) "
             "is present and enabled. Together they admit SSH and RDP from the whole internet to "
             "every instance in the network and every protocol between instances. They exist "
             "so a first VM works with no setup. An estate that still has them has never "
             "decided what should reach what. An attacker who gets onto any VM in the network "
             "reaches every other one on every port.",
             "SSH/RDP open to the whole internet, and unrestricted traffic between instances in the network.",
             ("Replace them with rules scoped to the real sources and targets, then delete "
              "them: gcloud compute firewall-rules delete default-allow-ssh default-allow-rdp "
              "default-allow-icmp default-allow-internal.",
              "Prefer deleting the default network itself (GCP-NET-01) and enforcing "
              "compute.skipDefaultNetworkCreation.",
              "Confirm no workload depended on them by reviewing firewall logs first."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-21", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<APP_SUBNET_CIDR>",
             "An enabled ingress firewall rule allows a database or cache port (MySQL, "
             "PostgreSQL, SQL Server, Oracle, MongoDB, Redis, memcached, Cassandra, "
             "Elasticsearch, CouchDB, Neo4j, InfluxDB, CockroachDB) from a source range that "
             "covers the whole internet. These engines were built for a trusted network. "
             "Several listen without authentication by default. The rest let an attacker "
             "guess passwords as fast as the network allows. Shodan-style scanners find an "
             "internet-exposed MongoDB or Redis within hours. Attackers then copy it, wipe "
             "it and demand a ransom. Exposed Redis also allows remote code execution "
             "through its config-rewrite functions.",
             "The data store on every targeted instance can be read, wiped or taken over from the internet.",
             ("Restrict the source to the application subnets: gcloud compute firewall-rules "
              "update <RULE> --source-ranges=<APP_SUBNET_CIDR>.",
              "Where a managed equivalent exists (Cloud SQL, Memorystore), move the data store "
              "behind private IP and delete the rule.",
              "Check the engine's logs for unknown clients and rotate its credentials if any "
              "appear."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-22", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=35.235.240.0/20",
             "An enabled ingress firewall rule allows a remote-administration port other than "
             "SSH or RDP (Telnet, VNC, WinRM, the Berkeley r-services, SNMP, Salt, Puppet or "
             "Webmin) from a source range that covers the whole internet. Telnet and rlogin "
             "send credentials in cleartext. VNC servers commonly run with no password or a "
             "weak one, and have had authentication-bypass bugs for many years. WinRM/Salt/"
             "Puppet are remote command execution by design. Each is a way to log in to the "
             "instance that the SSH and RDP controls (GCP-NET-03/04) never see.",
             "Administrative access to every targeted instance from the whole internet.",
             ("Replace the source with IAP TCP forwarding's range and tunnel through IAP: "
              "gcloud compute firewall-rules update <RULE> --source-ranges=35.235.240.0/20.",
              "Disable the service where it is not needed (Telnet, r-services, Webmin) and put "
              "configuration-management masters on a private subnet.",
              "Review the instance's auth logs for logins while the port was open."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-23", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<NODE_CIDR>",
             "An enabled ingress firewall rule allows a Kubernetes control-plane or node port "
             "(kube-apiserver 6443, etcd 2379/2380, kubelet 10250, the kubelet read-only port "
             "10255, kube-proxy, controller-manager, scheduler) from a source range that "
             "covers the whole internet. An exposed kubelet executes commands in any pod on "
             "the node when anonymous auth is on. The read-only port lists every pod, "
             "environment variable and image. etcd holds every Secret of the cluster in "
             "plaintext unless encryption at rest was configured. On GKE nodes these ports are "
             "meant to be reached only from the control plane and the node range.",
             "Cluster workloads and their secrets are reachable from the internet on every targeted node.",
             ("Restrict the source to the control-plane and node ranges: gcloud compute "
              "firewall-rules update <RULE> --source-ranges=<NODE_CIDR>.",
              "On GKE, let the cluster manage its own node rules and delete hand-written "
              "ones. On self-managed clusters disable anonymous kubelet auth and the 10255 port.",
              "Audit the cluster for workloads created from outside while the rule was open."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-24", SECTION, "CRITICAL", G.NETWORK,
             "gcloud compute firewall-rules delete <RULE>",
             "An enabled ingress firewall rule allows the Docker daemon API (2375 plain, 2376 "
             "TLS, 4243), Docker Swarm management (2377) or a registry port (5000) from a "
             "source range that covers the whole internet. The plain Docker API has no "
             "authentication. Anyone who reaches it starts a privileged container with the "
             "host filesystem mounted and is root on the VM in one request. Botnets scan for "
             "port 2375 all the time and deploy cryptominers within minutes of a daemon "
             "appearing. The TLS port is protected only by a client certificate, which "
             "usually nobody configures. An open registry exposes every image or lets an "
             "attacker change it.",
             "Root on every targeted instance, from the internet, without a credential.",
             ("Delete the rule: gcloud compute firewall-rules delete <RULE>; the Docker API "
              "should listen on a Unix socket or be reached over SSH, never on a public port.",
              "Check the targeted instances for unknown containers and cryptominers "
              "(docker ps -a, running processes) and rebuild any that ran exposed.",
              "If remote Docker access is required, require TLS client certificates and "
              "restrict the source to the management range."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-25", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<CLIENT_CIDR>",
             "An enabled ingress firewall rule allows a mail or DNS port (SMTP 25/465/587, "
             "POP3 110/995, IMAP 143/993, DNS 53) from a source range that covers the whole "
             "internet. An internet-reachable mail server on a VM becomes an open relay or a "
             "credential-stuffing target for every mailbox. Google blocks outbound port 25 "
             "from Compute Engine precisely because of abuse. An open resolver on port 53 "
             "gets used in DNS amplification attacks and lets an attacker poison the "
             "answers the VPC's own workloads receive. Neither service should be open to the "
             "internet from a VM when Google's managed equivalents exist.",
             "Open-relay, amplification and credential-stuffing exposure on every targeted instance.",
             ("Restrict the source to the clients that need it: gcloud compute firewall-rules "
              "update <RULE> --source-ranges=<CLIENT_CIDR>.",
              "Serve public DNS from Cloud DNS and mail through a managed provider. Keep VM "
              "resolvers recursive only for the VPC.",
              "Check the mail server's queue and the resolver's query log for abuse."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-26", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<INTERNAL_CIDR>",
             "An enabled ingress firewall rule allows a Windows file-sharing or directory "
             "port (SMB 445, NetBIOS 137-139, MS-RPC 135, LDAP 389/636, Kerberos 88, Global "
             "Catalog 3268/3269) from a source range that covers the whole internet. Exposed "
             "SMB is how EternalBlue-class worms and most ransomware families spread. "
             "LDAP that accepts anonymous access or password spraying lists every user and "
             "group of the directory. A domain controller or file server reachable on these "
             "ports from the internet is the most valuable target an attacker can find.",
             "Lateral-movement and directory-enumeration ports are reachable from the internet.",
             ("Restrict the source to the internal ranges that need the service: gcloud "
              "compute firewall-rules update <RULE> --source-ranges=<INTERNAL_CIDR>.",
              "Reach Windows hosts through IAP TCP forwarding or a VPN, never over public SMB "
              "or RPC.",
              "Review the hosts' security event logs for failed logons and new accounts."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-27", SECTION, "LOW", G.IN_TRANSIT,
             "gcloud compute firewall-rules update <RULE> --allow=tcp:443",
             "An enabled ingress firewall rule allows plain HTTP (TCP 80) from a source range "
             "that covers the whole internet. Everything a client sends on port 80 (session "
             "cookies, credentials, form data) crosses the internet in cleartext. Anyone on "
             "the path can read or change it. A VM serving HTTP directly also bypasses the "
             "load balancer, which is where TLS, Cloud Armor and logging are applied. The "
             "recommended pattern is HTTPS only, with port 80 answered by a load-balancer "
             "redirect and not by the instance.",
             "Client traffic to the targeted instances is readable and modifiable in transit.",
             ("Serve the application on HTTPS and remove port 80 from the rule: gcloud compute "
              "firewall-rules update <RULE> --allow=tcp:443.",
              "If HTTP must be answered, do it with an HTTP-to-HTTPS redirect on an external "
              "load balancer (GCP-NET-32), not on the VM.",
              "Set HSTS so returning browsers never try port 80 again."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-28", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute firewall-rules update <RULE> --source-ranges=35.235.240.0/20",
             "An enabled ingress firewall rule allows an administrative console or development "
             "port (Kibana, Grafana, Jupyter, Prometheus, SonarQube, Tomcat/AJP, RabbitMQ or "
             "ActiveMQ consoles, HDFS and YARN web UIs, ZooKeeper, Java RMI, alternate HTTP "
             "ports) from a source range that covers the whole internet. These interfaces are "
             "deployed with default or no credentials far more often than production "
             "front-ends. Several allow code execution without authentication (Jupyter, AJP "
             "'Ghostcat', RMI deserialisation). All of them show the internal details an "
             "attacker needs for the next step.",
             "Internal consoles on the targeted instances are reachable from the internet.",
             ("Restrict the source to IAP TCP forwarding or the corporate ranges: gcloud "
              "compute firewall-rules update <RULE> --source-ranges=35.235.240.0/20.",
              "Put consoles that must be shared behind an external load balancer with IAP "
              "(GCP-NET-35) and Cloud Armor.",
              "Verify every exposed console has authentication enabled and default "
              "credentials changed."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-29", SECTION, "LOW", G.BOUNDARY,
             "gcloud compute firewall-rules update <RULE> --source-ranges=<TIER_CIDR> "
             "--allow=tcp:<PORT>",
             "An enabled ingress firewall rule allows every protocol and port from a broad "
             "private range (an RFC 1918 block of /16 or wider, such as the default network's "
             "10.128.0.0/9). The network then has no internal separation. An attacker who "
             "compromises any one VM (a public web server, a forgotten test machine) reaches "
             "every other VM on every port. That includes databases and management interfaces "
             "that were never meant to receive traffic from the web tier. Separating traffic "
             "between instances by tier is what stops one compromised instance from "
             "becoming a compromise of the whole network.",
             "A compromise of any instance in the range reaches every other instance on every port.",
             ("Replace the rule with per-tier rules naming the source tier and the ports it "
              "needs: gcloud compute firewall-rules update <RULE> --source-ranges=<TIER_CIDR> "
              "--allow=tcp:<PORT>.",
              "Use target tags or service accounts so the rule reaches only the receiving tier.",
              "Use VPC Flow Logs (GCP-NET-08) to find the flows that really occur before "
              "restricting the rule."),
             "firewalls", "list firewall rules"),
    G.define("GCP-NET-30", SECTION, "HIGH", G.NETWORK,
             "gcloud compute firewall-policies rules update <PRIORITY> "
             "--firewall-policy=<POLICY> --src-ip-ranges=<CORPORATE_CIDR>",
             "A hierarchical or network firewall policy contains an enabled ingress allow rule "
             "whose source ranges cover the whole internet. Policy rules are evaluated BEFORE "
             "the VPC's own firewall rules. A project cannot override an allow that its "
             "organization or folder set. So a single rule here opens the allowed ports on "
             "every VM in every project the policy is associated with, whatever those projects' "
             "own rules say. It is the firewall misconfiguration that reaches furthest in GCP "
             "and the one project owners are least likely to see.",
             "Every project under the policy allows the rule's ports from the internet, whatever its own rules say.",
             ("Narrow the rule's source: gcloud compute firewall-policies rules update "
              "<PRIORITY> --firewall-policy=<POLICY> --src-ip-ranges=<CORPORATE_CIDR>, or "
              "delete it.",
              "List the associations (gcloud compute firewall-policies associations list "
              "--firewall-policy=<POLICY>) to see which folders and projects were exposed.",
              "Enable logging on policy rules so hits are visible to the projects they affect."),
             "firewall_policies", "list firewall policies"),
    # ── Cloud Router / NAT ──────────────────────────────────────────────────
    G.define("GCP-NET-31", SECTION, "LOW", G.LOGGING,
             "gcloud compute routers nats update <NAT> --router=<ROUTER> --region=<REGION> "
             "--enable-logging --log-filter=ALL",
             "A Cloud NAT gateway has logging disabled. Cloud NAT is the only egress path for "
             "VMs without public addresses, so its log is the only record that maps an "
             "outbound connection seen by an external party (a command-and-control server, an "
             "abuse report, a data-exfiltration destination) back to the internal VM that made "
             "it. Without it an investigation cannot go further than a NAT address shared by "
             "hundreds of instances, and egress to a known-bad host is not seen until the "
             "damage appears somewhere else.",
             "Outbound connections through the NAT cannot be attributed to the instance that made them.",
             ("Enable logging on the gateway: gcloud compute routers nats update <NAT> "
              "--router=<ROUTER> --region=<REGION> --enable-logging --log-filter=ALL "
              "(or ERRORS_ONLY for cost).",
              "Route the logs to the organization's sink and alert on connections to "
              "threat-intelligence indicators.",
              "Pair with VPC Flow Logs (GCP-NET-08) so the internal side of each flow is "
              "recorded too."),
             "routers", "list Cloud Routers"),
    # ── load balancer front ends ────────────────────────────────────────────
    G.define("GCP-NET-32", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud compute url-maps import <URL_MAP> --global --source=<redirect.yaml>",
             "An external forwarding rule sends internet traffic to a target HTTP proxy, so the "
             "load balancer serves plain HTTP, and no URL map in the project redirects HTTP to "
             "HTTPS. Every request and response on that front end (cookies, credentials, the "
             "application's data) crosses the internet in cleartext. Anyone on the path can "
             "read or change it. The HTTPS front end next to it does not protect anyone who "
             "was sent the HTTP link. Google's recommended pattern is an HTTP "
             "front end whose URL map only answers with a 301 to HTTPS.",
             "Clients can be served, or downgraded to, cleartext HTTP at the load balancer.",
             ("Give the HTTP proxy a URL map that only does the redirect: gcloud compute "
              "url-maps import <URL_MAP> --global --source=<redirect.yaml> with "
              "defaultUrlRedirect.httpsRedirect=true and redirectResponseCode=MOVED_PERMANENTLY_DEFAULT.",
              "Or delete the HTTP forwarding rule and serve HTTPS only: gcloud compute "
              "forwarding-rules delete <RULE> --global.",
              "Set HSTS on the HTTPS responses so browsers stop trying HTTP."),
             "forwarding_rules", "list forwarding rules"),
    G.define("GCP-NET-33", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute forwarding-rules delete <RULE> --region=<REGION>",
             "An external forwarding rule publishes a sensitive service port (a database, "
             "remote-administration, container or Kubernetes port) or every port (allPorts) "
             "on an internet-facing address. A network or passthrough load balancer forwards "
             "the raw connection to the backends. The service behind it is then open to the "
             "internet exactly as if the VM had the public address itself. The address is "
             "stable and widely published, so scanners find it at once. Load balancers exist "
             "to publish HTTP(S) and purpose-built public protocols, not to expose an "
             "administrative or data port.",
             "An internal service is published to the internet on a stable public address.",
             ("Delete the forwarding rule or change it to the ports the service is meant to "
              "publish: gcloud compute forwarding-rules delete <RULE> --region=<REGION>.",
              "Reach administrative ports through IAP TCP forwarding or a VPN, and keep "
              "databases on private addresses.",
              "Check the backends' logs for connections from unknown sources while the rule "
              "existed."),
             "forwarding_rules", "list forwarding rules"),
    G.define("GCP-NET-34", SECTION, "LOW", G.LOGGING,
             "gcloud compute backend-services update <BACKEND> --global --enable-logging "
             "--logging-sample-rate=1.0",
             "Request logging is disabled on the HTTP(S) load balancer's backend service (CIS "
             "GCP 2.17). The load balancer log is the only record of every request an "
             "internet client made: path, status, client address, latency, the Cloud Armor "
             "rule that matched. Without it a web attack, a credential-stuffing run or a "
             "data scrape against the application leaves no record at the edge. An "
             "investigation then has only what the application itself chose to write.",
             "Requests to the internet-facing application are not recorded at the edge.",
             ("Enable logging: gcloud compute backend-services update <BACKEND> --global "
              "--enable-logging --logging-sample-rate=1.0 (lower the rate for very high-volume "
              "services once a baseline exists).",
              "Export the logs to the organization's sink and build alerts on 4xx/5xx spikes "
              "and Cloud Armor denies.",
              "Repeat for every backend service the external URL map references."),
             "backend_services", "list backend services"),
    G.define("GCP-NET-35", SECTION, "LOW", G.AUTHZ,
             "gcloud compute backend-services update <BACKEND> --global --iap=enabled,"
             "oauth2-client-id=<ID>,oauth2-client-secret=<SECRET>",
             "An external HTTP(S) load balancer's backend service does not have Identity-Aware "
             "Proxy enabled. IAP is Google's zero-trust access proxy. It authenticates every "
             "request against Cloud Identity before it reaches the backend and enforces an IAM "
             "allow-list. An internal tool, admin console or pre-production environment can "
             "then be published on the internet without being reachable by anyone outside the "
             "organization. Without it the application's own login page is the only protection, "
             "and every vulnerability in it is exposed to the whole internet.",
             "The backend is reachable by anyone on the internet before any identity is checked.",
             ("Enable IAP on the backend service: gcloud compute backend-services update "
              "<BACKEND> --global --iap=enabled,oauth2-client-id=<ID>,oauth2-client-secret=<SECRET>.",
              "Grant roles/iap.httpsResourceAccessor to the groups that should reach it and "
              "restrict the backend firewall to the IAP/health-check ranges (CIS 3.12).",
              "Leave IAP off only on backends that are meant to be public, and record why."),
             "backend_services", "list backend services"),
    G.define("GCP-NET-36", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud compute target-ssl-proxies update <PROXY> --ssl-policy=<POLICY>",
             "The external SSL proxy load balancer uses the default SSL policy. The default "
             "allows TLS 1.0 and 1.1 and their weak cipher suites. Downgrade and "
             "padding-oracle attacks exploit these, and PCI DSS has prohibited them since "
             "2018. CIS GCP 3.11 names the SSL proxy together with the HTTPS proxy for exactly "
             "this reason. The two are read from different resources, so a policy fixed on the "
             "HTTPS proxies (GCP-NET-13) does nothing for this one. The proxy terminates TLS "
             "for every TCP backend behind it.",
             "Clients can negotiate deprecated TLS versions and weak ciphers to the SSL proxy.",
             ("Create a policy: gcloud compute ssl-policies create <POLICY> --profile=MODERN "
              "--min-tls-version=1.2.",
              "Attach it: gcloud compute target-ssl-proxies update <PROXY> --ssl-policy=<POLICY>.",
              "Test with an external scanner that TLS 1.0/1.1 are refused."),
             "target_ssl_proxies", "list SSL proxies"),
    G.define("GCP-NET-37", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud compute ssl-policies update <POLICY> --profile=MODERN --min-tls-version=1.2",
             "The SSL policy uses the CUSTOM profile and enables a cipher suite without forward "
             "secrecy (static RSA key exchange) or with 3DES (TLS_RSA_WITH_3DES_EDE_CBC_SHA and "
             "the TLS_RSA_WITH_AES_* suites CIS GCP 3.11 lists). Without forward secrecy, "
             "anyone who later gets the server's private key can decrypt a recorded session. "
             "3DES is open to the Sweet32 birthday attack on long-lived "
             "connections. GCP-NET-14 covers the COMPATIBLE profile and TLS below 1.2. This "
             "check covers the CUSTOM profile adding the same suites back one by one.",
             "Load balancers using this policy accept non-forward-secret or 3DES cipher suites.",
             ("Switch to a Google-curated profile: gcloud compute ssl-policies update <POLICY> "
              "--profile=MODERN --min-tls-version=1.2 (or RESTRICTED).",
              "If CUSTOM is required, keep only ECDHE suites: gcloud compute ssl-policies "
              "update <POLICY> --profile=CUSTOM --custom-features=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,"
              "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.",
              "Re-scan the front ends with an external TLS scanner."),
             "ssl_policies", "list SSL policies"),
    # ── Cloud Armor, continued ──────────────────────────────────────────────
    G.define("GCP-NET-38", SECTION, "MEDIUM", G.PATCHING,
             "gcloud compute security-policies rules create 1000 --security-policy=<POLICY> "
             "--expression=\"evaluatePreconfiguredWaf('cve-canary')\" --action=deny-403",
             "The Cloud Armor security policy has no enforced rule that evaluates the "
             "'cve-canary' preconfigured WAF rule set. cve-canary is the rule set Google "
             "updates within hours of a widely exploited vulnerability (it released the Log4j "
             "JNDI-lookup signatures for CVE-2021-44228 the day they were needed). It is the "
             "one virtual patch an operator gets at no cost while the application itself is "
             "still unpatched. A policy without it, or with it in preview or on an allow "
             "action, gives the backends none of that protection in the period when they "
             "need it.",
             "Backends receive mass-exploited request patterns Google already knows how to block.",
             ("Add a blocking rule: gcloud compute security-policies rules create 1000 "
              "--security-policy=<POLICY> --expression=\"evaluatePreconfiguredWaf('cve-canary')\" "
              "--action=deny-403.",
              "Run it in --preview first, review the logs for false positives, then enforce.",
              "Add the other preconfigured rule sets (sqli, xss, rce, lfi) at the sensitivity "
              "the application tolerates."),
             "security_policies", "list Cloud Armor policies"),
    G.define("GCP-NET-39", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute security-policies rules update <PRIORITY> --security-policy=<POLICY> "
             "--no-preview",
             "The Cloud Armor security policy enforces nothing. It has no blocking rule (every "
             "rule allows, or the only rule is the default allow), or every blocking rule is in "
             "preview mode, which logs matches and lets the request through. A backend service "
             "with such a policy attached passes a 'Cloud Armor attached' check (GCP-NET-15) "
             "but still receives every request the internet sends. This is worse than no policy "
             "because the dashboard shows it as protected. Preview is for tuning. A policy that "
             "stays in preview is a WAF that was never turned on.",
             "The attached backends are unprotected but appear to have a WAF.",
             ("Take tuned rules out of preview: gcloud compute security-policies rules update "
              "<PRIORITY> --security-policy=<POLICY> --no-preview.",
              "Add at least the preconfigured WAF rules (GCP-NET-38) and a rate limit, or set "
              "the default rule to deny with an allow-list of the real clients.",
              "Review the preview logs to confirm the rules match what they should before "
              "enforcing."),
             "security_policies", "list Cloud Armor policies"),
    G.define("GCP-NET-40", SECTION, "LOW", G.IN_TRANSIT,
             "gcloud compute target-https-proxies update <PROXY> --quic-override=ENABLE",
             "QUIC (HTTP/3) is explicitly disabled on the external HTTPS proxy. HTTP/3 runs only "
             "over TLS 1.3, so a client that negotiates it cannot be downgraded to an older "
             "protocol version or a weak cipher suite, whatever the SSL policy says. Disabling "
             "it forces every client back onto TCP. There the proxy's SSL policy is the only "
             "lower limit, and a weak policy (GCP-NET-13/14) can be used. Google's default "
             "(quicOverride NONE) enables HTTP/3, so a DISABLE is a deliberate choice that "
             "should have a recorded reason.",
             "All clients stay on the TCP/TLS path, where the SSL policy is the only lower limit.",
             ("Re-enable it: gcloud compute target-https-proxies update <PROXY> "
              "--quic-override=ENABLE (or NONE for the platform default).",
              "If it was disabled for a client compatibility reason, record it and make sure "
              "the SSL policy enforces TLS 1.2+ with a MODERN profile.",
              "Confirm with curl --http3 that HTTP/3 is negotiated."),
             "target_https_proxies", "list HTTPS proxies"),
    # ── Cloud DNS, continued ────────────────────────────────────────────────
    G.define("GCP-NET-41", SECTION, "LOW", G.LOGGING,
             "gcloud dns managed-zones update <ZONE> --log-dns-queries",
             "Query logging is off on the public Cloud DNS zone. For a public zone the log is "
             "the record of who resolved the organization's names and when. It shows "
             "reconnaissance (enumeration of hosts before an attack), a subdomain being "
             "resolved after its target was deleted (takeover), and the first lookups of a "
             "phishing domain impersonating a service. GCP-NET-12 covers the VPC's private "
             "resolution through DNS policies. A public zone's logging is set on the zone "
             "itself and is a separate setting.",
             "Resolution of the organization's public names leaves no record.",
             ("Enable it: gcloud dns managed-zones update <ZONE> --log-dns-queries.",
              "Route the logs to the SIEM and alert on lookups of records that should not "
              "exist.",
              "Repeat for every public zone the organization serves."),
             "dns_zones", "list Cloud DNS zones"),
    # ── VPC networks, continued ─────────────────────────────────────────────
    G.define("GCP-NET-42", SECTION, "LOW", G.BOUNDARY,
             "gcloud compute networks peerings update <PEERING> --network=<NETWORK> "
             "--no-export-custom-routes",
             "The VPC network exports its custom routes to a peered network. Custom routes "
             "include static routes to network appliances, routes learned from on-premises "
             "over VPN or Interconnect and any 0.0.0.0/0 default sending traffic through a "
             "proxy. Exporting them gives the peer a path into every network this one can "
             "reach, which is much more than the subnet ranges peering shares by default. If "
             "the peer is a partner's or another team's VPC, a compromise there now has a "
             "route into the corporate network.",
             "The peered network can reach everything this network's custom routes reach.",
             ("Stop exporting: gcloud compute networks peerings update <PEERING> "
              "--network=<NETWORK> --no-export-custom-routes.",
              "Where a specific route must be shared, document it and keep the peer's import "
              "flag and firewall rules equally narrow.",
              "Review the peer's firewall rules for what the exported routes now expose."),
             "networks", "list VPC networks"),
    G.define("GCP-NET-43", SECTION, "LOW", G.BOUNDARY,
             "gcloud compute firewall-rules create deny-egress-internet --network=<NETWORK> "
             "--direction=EGRESS --action=DENY --rules=all --destination-ranges=0.0.0.0/0 "
             "--priority=65000",
             "The VPC network has no egress deny rule to the internet, so the implied "
             "allow-all egress rule applies and every VM can open a connection to any address "
             "on any port. Egress control is what contains a compromised instance. Without it "
             "the attacker downloads tools, exfiltrates data to a bucket they own and contacts "
             "command-and-control with nothing to stop them, even though every ingress control "
             "in the network passed. Google's own detector (EGRESS_DENY_RULE_NOT_SET) reports "
             "exactly this.",
             "A compromised instance can reach any internet host. Nothing limits exfiltration.",
             ("Add a low-priority egress deny: gcloud compute firewall-rules create "
              "deny-egress-internet --network=<NETWORK> --direction=EGRESS --action=DENY "
              "--rules=all --destination-ranges=0.0.0.0/0 --priority=65000.",
              "Allow the egress the workloads need above it (Private Google Access for Google "
              "APIs, Cloud NAT with specific destinations, the update mirrors).",
              "Enable logging on the deny rule and review what it blocks before enforcing in "
              "production."),
             "networks", "list VPC networks"),
    G.define("GCP-NET-44", SECTION, "HIGH", G.DNS,
             "gcloud dns record-sets delete <NAME> --zone=<ZONE> --type=CNAME",
             "A record in a public Cloud DNS zone points at a Cloud Storage host, "
             "<bucket>.storage.googleapis.com, for a bucket no project in this scope holds. "
             "Bucket names are one namespace shared by every Cloud Storage user, and Google "
             "says that after a bucket is deleted anyone can reuse its name. A name without "
             "a dot needs no domain verification. So if no one holds the bucket, anyone can "
             "create it and serve their own content, scripts or phishing pages on the "
             "organization's name. If the bucket is in a project outside this scope, the "
             "content on the name is controlled from outside what is scanned.",
             "Someone else can serve content on the organization's domain name.",
             ("If the record is no longer used, delete it: gcloud dns record-sets delete "
              "<NAME> --zone=<ZONE> --type=CNAME.",
              "If it is used, make sure a project you control holds the bucket, and scan "
              "that project.",
              "Re-scan and confirm GCP-NET-44 passes."),
             "dns_record_sets", "list each Cloud DNS zone's record sets"),
]
DEFS = {d.id: d for d in _D}


def _is_default_network(rec: AssetRecord) -> Tuple[str, str]:
    name = str(G.prop(rec, "name") or rec.name)
    return ("FAIL", "default network present") if name == "default" else \
        ("PASS", f"network {name}")


def _network_mode(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "IPv4Range"):
        return "FAIL", "legacy network"
    auto = G.prop(rec, "autoCreateSubnetworks")
    if auto is None:
        return "WARN", "autoCreateSubnetworks not stated"
    return ("FAIL", "auto-mode network") if auto else ("PASS", "custom-mode network")


def _internet_ingress(rec: AssetRecord):
    """The internet-covering source ranges of an enabled INGRESS allow rule, else []."""
    if G.prop(rec, "disabled"):
        return []
    if str(G.prop(rec, "direction") or "INGRESS").upper() != "INGRESS":
        return []
    if not G.prop(rec, "allowed"):
        return []
    ranges = [str(r) for r in (G.prop(rec, "sourceRanges") or [])]
    return G.internet_covering(ranges)


def _port_from_internet(port: int, label: str):
    def check(rec: AssetRecord) -> Tuple[str, str]:
        if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
            return "WARN", "rule has neither allowed nor denied stated"
        wide = _internet_ingress(rec)
        if wide and G.rule_allows_port(G.prop(rec, "allowed"), port):
            return "FAIL", f"{label} ({port}) open from {', '.join(wide)}"
        return "PASS", f"{label} not open to the internet"
    return check


def _all_ports_from_internet(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
        return "WARN", "rule has neither allowed nor denied stated"
    wide = _internet_ingress(rec)
    if not wide:
        return "PASS", "not an internet-wide ingress allow"
    allowed = G.prop(rec, "allowed")
    if G.rule_allows_everything(allowed):
        return "FAIL", f"all protocols and ports open from {', '.join(wide)}"
    for a in allowed:
        proto = str(a.get("IPProtocol") or "").lower()
        if proto in ("tcp", "udp") and not a.get("ports"):
            return "FAIL", f"all {proto} ports open from {', '.join(wide)}"
        if proto in ("tcp", "udp") and _covers_every_port(a.get("ports") or []):
            return "FAIL", f"all {proto} ports open from {', '.join(wide)}"
    return "PASS", "internet ingress limited to specific ports"


def _sensitive_from_internet(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
        return "WARN", "rule has neither allowed nor denied stated"
    wide = _internet_ingress(rec)
    if not wide:
        return "PASS", "not an internet-wide ingress allow"
    allowed = G.prop(rec, "allowed")
    if G.rule_allows_everything(allowed):
        return "PASS", "judged by GCP-NET-05 (everything open)"
    hits = [f"{label} ({port})" for port, label in sorted(SENSITIVE_PORTS.items())
            if port not in (22, 3389) and G.rule_allows_port(allowed, port)]
    if hits:
        return "FAIL", "open from the internet: " + ", ".join(hits)
    return "PASS", "no sensitive service port open to the internet"


def _fw_logging(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "rule disabled"
    v = G.prop(rec, "logConfig", "enable")
    if v is None:
        return "FAIL", "logging not configured"
    return ("PASS", "logging enabled") if v else ("FAIL", "logging disabled")


def _flow_logs(rec: AssetRecord) -> Tuple[str, str]:
    purpose = str(G.prop(rec, "purpose") or "PRIVATE")
    if purpose not in ("PRIVATE", "PRIVATE_RFC_1918"):
        return "PASS", f"{purpose} subnet (flow logs not applicable)"
    v = G.prop(rec, "logConfig", "enable")
    if v is None:
        v = G.prop(rec, "enableFlowLogs")
    if v is None:
        return "FAIL", "flow logs not configured"
    return ("PASS", "flow logs enabled") if v else ("FAIL", "flow logs disabled")


def _private_google_access(rec: AssetRecord) -> Tuple[str, str]:
    purpose = str(G.prop(rec, "purpose") or "PRIVATE")
    if purpose not in ("PRIVATE", "PRIVATE_RFC_1918"):
        return "PASS", f"{purpose} subnet (not applicable)"
    v = G.prop(rec, "privateIpGoogleAccess")
    return G.flag(v is not None, not bool(v), fail="Private Google Access disabled",
                  ok="Private Google Access enabled", unstated="privateIpGoogleAccess not stated")


def _dnssec(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "visibility") or "public") != "public":
        return "PASS", "private zone (DNSSEC not applicable)"
    state = G.prop(rec, "dnssecConfig", "state")
    if state is None:
        return "FAIL", "DNSSEC not configured"
    return ("PASS", "DNSSEC on") if str(state) == "on" else ("FAIL", f"DNSSEC {state}")


def _dnssec_algorithms(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "visibility") or "public") != "public":
        return "PASS", "private zone (not applicable)"
    specs = G.prop(rec, "dnssecConfig", "defaultKeySpecs")
    if not specs:
        return "PASS", "no DNSSEC key specs (judged by GCP-NET-10)"
    weak = [f"{s.get('keyType')}={s.get('algorithm')}" for s in specs
            if str(s.get("algorithm") or "").lower() == "rsasha1"]
    if weak:
        return "FAIL", "RSASHA1 in use: " + ", ".join(weak)
    return "PASS", "no RSASHA1 key"


def _https_proxy_policy(rec: AssetRecord) -> Tuple[str, str]:
    pol = G.prop(rec, "sslPolicy")
    if not pol:
        return "FAIL", "default SSL policy (TLS 1.0 admitted)"
    return "PASS", "custom SSL policy " + str(pol).rsplit("/", 1)[-1]


def _ssl_policy(rec: AssetRecord) -> Tuple[str, str]:
    minv = str(G.prop(rec, "minTlsVersion") or "")
    profile = str(G.prop(rec, "profile") or "")
    if not minv and not profile:
        return "WARN", "minTlsVersion and profile not stated"
    problems = []
    if minv in ("TLS_1_0", "TLS_1_1"):
        problems.append(f"minimum {minv}")
    if profile == "COMPATIBLE":
        problems.append("COMPATIBLE profile")
    if problems:
        return "FAIL", "; ".join(problems)
    if not minv:
        # The floor was not in the record. It used to be printed as TLS_1_2 and passed:
        # a version nobody read (adversarial review 2026-11-22).
        return "WARN", f"minTlsVersion not stated (profile {profile})"
    return "PASS", f"{minv} / {profile or 'profile not stated'}"


def _armor(rec: AssetRecord) -> Tuple[str, str]:
    scheme = str(G.prop(rec, "loadBalancingScheme") or "")
    if not scheme:
        # Not stated is not internal: GCP-NET-35 already answers WARN for the same record
        # (adversarial review 2026-11-22).
        return "WARN", "loadBalancingScheme not stated"
    if scheme not in ("EXTERNAL", "EXTERNAL_MANAGED"):
        return "PASS", f"{scheme} backend (Cloud Armor not applicable)"
    if G.prop(rec, "securityPolicy"):
        return "PASS", "Cloud Armor policy attached"
    return "FAIL", "external backend without a Cloud Armor policy"


def _adaptive(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "adaptiveProtectionConfig", "layer7DdosDefenseConfig", "enable")
    if v is None:
        return "FAIL", "Adaptive Protection not configured"
    return ("PASS", "Adaptive Protection enabled") if v else ("FAIL", "Adaptive Protection disabled")


def _unused_address(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "addressType") or "EXTERNAL") != "EXTERNAL":
        return "PASS", "internal address"
    status = str(G.prop(rec, "status") or "")
    if not status:
        return "WARN", "status not stated"
    return ("FAIL", "reserved and unused") if status == "RESERVED" else ("PASS", status.lower())


def _dns_logging_project(project: str, inv, snap):
    nets = inv.get("networks", [])
    pols = inv.get("dns_policies", [])
    logged = set()
    for p in pols:
        if G.prop(p, "enableLogging"):
            for n in G.prop(p, "networks") or []:
                logged.add(str(n.get("networkUrl") or "").rsplit("/", 1)[-1])
    rows = []
    for n in nets:
        name = str(G.prop(n, "name") or n.name)
        if name in logged:
            rows.append(("PASS", n.id, f"DNS query logging on | {name}"))
        else:
            rows.append(("FAIL", n.id, f"no DNS policy with logging | {name}"))
    return rows


# ── firewall rules, continued ─────────────────────────────────────────────────
def _everything_label(allowed):
    """'all protocols and ports' / 'all tcp ports' when the allowed list opens everything
    for some protocol; None when it names specific ports."""
    if G.rule_allows_everything(allowed):
        return "all protocols and ports"
    for a in allowed or ():
        proto = str(a.get("IPProtocol") or a.get("ipProtocol") or "").lower()
        if proto in ("tcp", "udp") and not a.get("ports"):
            return f"all {proto} ports"
        if proto in ("tcp", "udp") and _covers_every_port(a.get("ports") or []):
            return f"all {proto} ports"
    return None


def _covers_every_port(ports) -> bool:
    """Do these port entries ("22", "1000-2000") together cover every port 1-65535?

    The test was two literal strings, "0-65535" and "1-65535", so the same opening
    written as "0-32767" and "32768-65535" passed as "limited to specific ports"
    (adversarial review 2026-11-22). An entry that does not parse covers nothing."""
    spans = []
    for p in ports:
        lo, _, hi = str(p).strip().partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            continue
        if a <= b:
            spans.append((max(a, 1), min(b, 65535)))
    reach = 0                      # every port up to `reach` is covered
    for a, b in sorted(spans):
        if a > reach + 1:
            return False
        reach = max(reach, b)
    return reach >= 65535


def _family_from_internet(label: str, ports):
    """A check per port family: FAIL when an internet-wide ingress allow reaches any port
    of the family. A rule that opens everything is GCP-NET-05's finding."""
    def check(rec: AssetRecord) -> Tuple[str, str]:
        if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
            return "WARN", "rule has neither allowed nor denied stated"
        wide = _internet_ingress(rec)
        if not wide:
            return "PASS", "not an internet-wide ingress allow"
        allowed = G.prop(rec, "allowed")
        if G.rule_allows_everything(allowed):
            return "PASS", "judged by GCP-NET-05 (everything open)"
        hits = [f"{name} ({port})" for port, name in sorted(ports.items())
                if G.rule_allows_port(allowed, port)]
        if hits:
            return "FAIL", f"{label} port open from {', '.join(wide)}: " + ", ".join(hits)
        return "PASS", f"no {label} port open to the internet"
    return check


def _no_target_from_internet(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
        return "WARN", "rule has neither allowed nor denied stated"
    wide = _internet_ingress(rec)
    if not wide:
        return "PASS", "not an internet-wide ingress allow"
    if G.prop(rec, "targetTags") or G.prop(rec, "targetServiceAccounts"):
        return "PASS", "internet ingress scoped to a target"
    return "FAIL", f"internet ingress from {', '.join(wide)} applies to every instance in the network"


def _egress_allow_all(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "direction") or "INGRESS").upper() != "EGRESS":
        return "PASS", "ingress rule (not applicable)"
    if G.prop(rec, "disabled"):
        return "PASS", "rule disabled"
    if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
        return "WARN", "rule has neither allowed nor denied stated"
    allowed = G.prop(rec, "allowed")
    if not allowed:
        return "PASS", "egress deny rule"
    dests = [str(d) for d in (G.prop(rec, "destinationRanges") or [])]
    # An egress rule with no destination range applies to every destination.
    wide = G.internet_covering(dests) if dests else ["any destination"]
    if not wide:
        return "PASS", "egress limited to specific destinations"
    label = _everything_label(allowed)
    if label:
        return "FAIL", f"{label} allowed out to {', '.join(wide)}"
    return "PASS", "internet egress limited to specific ports"


def _default_rule_in_use(rec: AssetRecord) -> Tuple[str, str]:
    name = str(G.prop(rec, "name") or rec.name)
    if name not in DEFAULT_RULE_NAMES:
        return "PASS", "not a default-network rule"
    if G.prop(rec, "disabled"):
        return "PASS", f"{name} disabled"
    return "FAIL", f"{name} present and enabled"


def _private_wide(cidr: str) -> bool:
    """An RFC 1918 block of /16 or wider (10.0.0.0/8, 10.128.0.0/9, 172.16.0.0/12, ...)."""
    import ipaddress
    try:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        return False
    return net.version == 4 and net.is_private and not net.is_loopback and net.prefixlen <= 16


def _flat_internal(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "allowed") is None and G.prop(rec, "denied") is None:
        return "WARN", "rule has neither allowed nor denied stated"
    if G.prop(rec, "disabled") or not G.prop(rec, "allowed"):
        return "PASS", "disabled or a deny rule"
    if str(G.prop(rec, "direction") or "INGRESS").upper() != "INGRESS":
        return "PASS", "egress rule (not applicable)"
    sources = [str(s) for s in (G.prop(rec, "sourceRanges") or [])]
    if not sources:
        return "PASS", "no source range (tag- or account-sourced rule)"
    if G.internet_covering(sources):
        return "PASS", "internet-sourced (judged by GCP-NET-05/06)"
    broad = [s for s in sources if _private_wide(s)]
    if not broad:
        return "PASS", "sources narrower than a /16"
    label = _everything_label(G.prop(rec, "allowed"))
    if label:
        return "FAIL", f"{label} allowed from {', '.join(broad)} (flat internal network)"
    return "PASS", "internal traffic limited to specific ports"


def _policy_internet_ingress(rec: AssetRecord) -> Tuple[str, str]:
    rules = G.prop(rec, "rules")
    if rules is None:
        return "WARN", "rules not stated"
    hits = []
    for r in rules:
        if r.get("disabled"):
            continue
        if str(r.get("direction") or "INGRESS").upper() != "INGRESS":
            continue
        if str(r.get("action") or "").lower() != "allow":
            continue
        match = r.get("match") or {}
        wide = G.internet_covering([str(s) for s in (match.get("srcIpRanges") or [])])
        if not wide:
            continue
        l4 = [{"IPProtocol": c.get("ipProtocol"), "ports": c.get("ports")}
              for c in (match.get("layer4Configs") or [])]
        # A hierarchical rule is judged like a VPC rule: everything, or a sensitive port,
        # from the internet is the defect; a web port alone is what NET-27 reports.
        if G.rule_allows_everything(l4):
            ports = "everything"
        else:
            open_ports = [f"{label} ({port})" for port, label in sorted(SENSITIVE_PORTS.items())
                          if G.rule_allows_port(l4, port)]
            if not open_ports:
                continue
            ports = ", ".join(open_ports)
        hits.append(f"priority {r.get('priority')} allows {ports} from {', '.join(wide)}")
    n_assoc = len(G.prop(rec, "associations") or [])
    if hits:
        return "FAIL", f"{'; '.join(hits)} ({n_assoc} association(s))"
    return "PASS", f"no internet-wide ingress allow in {len(rules)} rule(s)"


# ── Cloud Router / NAT ────────────────────────────────────────────────────────
def _nat_logging(rec: AssetRecord) -> Tuple[str, str]:
    nats = G.prop(rec, "nats")
    if not nats:
        return "PASS", "no Cloud NAT gateway on this router"
    off = [str(n.get("name") or "?") for n in nats if not (n.get("logConfig") or {}).get("enable")]
    if off:
        return "FAIL", "NAT logging off: " + ", ".join(off)
    return "PASS", f"logging on for {len(nats)} NAT gateway(s)"


# ── load balancer front ends ──────────────────────────────────────────────────
def _external_scheme(rec: AssetRecord):
    return str(G.prop(rec, "loadBalancingScheme") or "")


def _forwarding_ports(rec: AssetRecord):
    """The (lo, hi) ranges a forwarding rule publishes, from ``ports`` and ``portRange``."""
    out = []
    for p in G.prop(rec, "ports") or []:
        p = str(p)
        lo, _, hi = p.partition("-")
        if lo.isdigit():
            out.append((int(lo), int(hi) if hi.isdigit() else int(lo)))
    pr = str(G.prop(rec, "portRange") or "")
    if pr:
        lo, _, hi = pr.partition("-")
        if lo.isdigit():
            out.append((int(lo), int(hi) if hi.isdigit() else int(lo)))
    return out


def _forwarding_sensitive_port(rec: AssetRecord) -> Tuple[str, str]:
    scheme = _external_scheme(rec)
    if not scheme:
        return "WARN", "loadBalancingScheme not stated"
    if scheme not in ("EXTERNAL", "EXTERNAL_MANAGED"):
        return "PASS", f"{scheme} forwarding rule (not internet-facing)"
    if G.prop(rec, "allPorts"):
        return "FAIL", "every port published on an external address"
    ranges = _forwarding_ports(rec)
    if not ranges:
        return "WARN", "ports and portRange not stated"
    hits = [f"{label} ({port})" for port, label in sorted(SENSITIVE_PORTS.items())
            if any(lo <= port <= hi for lo, hi in ranges)]
    if hits:
        return "FAIL", "published on an external address: " + ", ".join(hits)
    return "PASS", "no sensitive port published"


def _http_front_end_project(project: str, inv, snap):
    rules = inv.get("forwarding_rules", [])
    maps = inv.get("url_maps", [])
    redirecting = any((G.prop(m, "defaultUrlRedirect") or {}).get("httpsRedirect") for m in maps)
    rows = []
    for r in rules:
        name = str(G.prop(r, "name") or r.name)
        scheme = _external_scheme(r)
        target = str(G.prop(r, "target") or "")
        if scheme not in ("EXTERNAL", "EXTERNAL_MANAGED"):
            rows.append(("PASS", r.id, f"{scheme or 'internal'} rule (not internet-facing) | {name}"))
        elif "/targetHttpProxies/" not in target:
            rows.append(("PASS", r.id, f"not a plain-HTTP front end | {name}"))
        elif redirecting:
            rows.append(("WARN", r.id, "plain-HTTP front end; an HTTPS-redirect URL map exists in the "
                                       "project but the proxy linking them is not read "
                                       f"(targetHttpProxies family absent) | {name}"))
        else:
            rows.append(("FAIL", r.id, f"plain-HTTP front end and no URL map redirects to HTTPS | {name}"))
    return rows


def _http_protocol(rec: AssetRecord):
    return str(G.prop(rec, "protocol") or "").upper()


def _lb_logging(rec: AssetRecord) -> Tuple[str, str]:
    proto = _http_protocol(rec)
    if not proto:
        return "WARN", "protocol not stated"
    if proto not in ("HTTP", "HTTPS", "HTTP2", "GRPC"):
        return "PASS", f"{proto} backend (CIS 2.17 scopes HTTP(S) load balancers)"
    v = G.prop(rec, "logConfig", "enable")
    if v is None:
        return "FAIL", "request logging not configured"
    return ("PASS", "request logging enabled") if v else ("FAIL", "request logging disabled")


def _iap(rec: AssetRecord) -> Tuple[str, str]:
    scheme = _external_scheme(rec)
    if not scheme:
        return "WARN", "loadBalancingScheme not stated"
    if scheme not in ("EXTERNAL", "EXTERNAL_MANAGED"):
        return "PASS", f"{scheme} backend (IAP applies to external HTTP(S) backends)"
    if _http_protocol(rec) not in ("HTTP", "HTTPS", "HTTP2", ""):
        return "PASS", f"{_http_protocol(rec)} backend (IAP not applicable)"
    if (G.prop(rec, "iap") or {}).get("enabled"):
        return "PASS", "IAP enabled"
    return "FAIL", "IAP not enabled on an external HTTP(S) backend"


def _ssl_proxy_policy(rec: AssetRecord) -> Tuple[str, str]:
    pol = G.prop(rec, "sslPolicy")
    if not pol:
        return "FAIL", "default SSL policy (TLS 1.0 admitted)"
    return "PASS", "custom SSL policy " + str(pol).rsplit("/", 1)[-1]


def _ssl_policy_custom_ciphers(rec: AssetRecord) -> Tuple[str, str]:
    profile = str(G.prop(rec, "profile") or "")
    if profile != "CUSTOM":
        return "PASS", f"{profile or 'default'} profile (cipher set fixed by Google; judged by GCP-NET-14)"
    features = G.prop(rec, "customFeatures")
    if features is None:
        return "WARN", "CUSTOM profile with customFeatures not stated"
    weak = sorted(set(str(f) for f in features) & set(WEAK_TLS_FEATURES))
    if weak:
        return "FAIL", "weak cipher suites enabled: " + ", ".join(weak)
    return "PASS", "CUSTOM profile without RSA-key-exchange or 3DES suites"


# ── Cloud Armor, continued ────────────────────────────────────────────────────
def _blocking(rule) -> bool:
    action = str(rule.get("action") or "").lower()
    return action.startswith(("deny", "throttle", "rate_based_ban", "redirect"))


def _armor_cve_canary(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "type") or "") == "CLOUD_ARMOR_EDGE":
        return "PASS", "edge policy (WAF rules not applicable)"
    rules = G.prop(rec, "rules")
    if rules is None:
        return "WARN", "rules not stated"
    canary = [r for r in rules
              if "cve-canary" in str(((r.get("match") or {}).get("expr") or {}).get("expression") or "")]
    if not canary:
        return "FAIL", "no rule evaluates the cve-canary preconfigured WAF rule set"
    if any(_blocking(r) and not r.get("preview") for r in canary):
        return "PASS", "cve-canary enforced"
    return "FAIL", "cve-canary rule present but not blocking (allow action or preview mode)"


def _armor_enforces(rec: AssetRecord) -> Tuple[str, str]:
    rules = G.prop(rec, "rules")
    if rules is None:
        return "WARN", "rules not stated"
    default = [r for r in rules if int(r.get("priority") or 0) == ARMOR_DEFAULT_PRIORITY]
    if any(_blocking(r) and not r.get("preview") for r in default):
        return "PASS", "default rule denies (allow-list posture)"
    enforced = [r for r in rules if int(r.get("priority") or 0) != ARMOR_DEFAULT_PRIORITY
                and _blocking(r) and not r.get("preview")]
    if enforced:
        return "PASS", f"{len(enforced)} enforced blocking rule(s)"
    previewed = [r for r in rules if _blocking(r) and r.get("preview")]
    if previewed:
        return "FAIL", f"every blocking rule is in preview ({len(previewed)}); nothing is enforced"
    return "FAIL", "no blocking rule; the policy allows everything"


def _quic(rec: AssetRecord) -> Tuple[str, str]:
    v = str(G.prop(rec, "quicOverride") or "NONE").upper()
    if v == "DISABLE":
        return "FAIL", "QUIC explicitly disabled"
    return "PASS", "HTTP/3 enabled" if v == "ENABLE" else "platform default (HTTP/3 on)"


# ── Cloud DNS, continued ──────────────────────────────────────────────────────
def _zone_logging(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "visibility") or "public") != "public":
        return "PASS", "private zone (query logging is the DNS policy's, GCP-NET-12)"
    if G.prop(rec, "cloudLoggingConfig", "enableLogging"):
        return "PASS", "query logging on"
    return "FAIL", "query logging off"


# ── VPC networks, continued ───────────────────────────────────────────────────
def _peering_exports(rec: AssetRecord) -> Tuple[str, str]:
    peerings = G.prop(rec, "peerings") or []
    if not peerings:
        return "PASS", "no VPC peering"
    exporting = [str(p.get("name") or "?") for p in peerings if p.get("exportCustomRoutes")]
    if exporting:
        return "FAIL", "custom routes exported to: " + ", ".join(exporting)
    return "PASS", f"{len(peerings)} peering(s) without custom-route export"


def _egress_deny_project(project: str, inv, snap):
    nets = inv.get("networks", [])
    denies = set()
    for fw in inv.get("firewalls", []):
        if G.prop(fw, "disabled") or not G.prop(fw, "denied"):
            continue
        if str(G.prop(fw, "direction") or "INGRESS").upper() != "EGRESS":
            continue
        dests = [str(d) for d in (G.prop(fw, "destinationRanges") or [])]
        if dests and not G.internet_covering(dests):
            continue
        # A deny of one port (tcp/25), or a deny aimed at tagged instances only, leaves
        # the implied allow-all egress standing for everything else. Either counted as
        # "egress deny to the internet present" (adversarial review 2026-11-22).
        if not G.rule_allows_everything(G.prop(fw, "denied")):
            continue
        if G.prop(fw, "targetTags") or G.prop(fw, "targetServiceAccounts"):
            continue
        denies.add(str(G.prop(fw, "network") or "").rsplit("/", 1)[-1])
    rows = []
    for n in nets:
        name = str(G.prop(n, "name") or n.name)
        if name in denies:
            rows.append(("PASS", n.id, f"egress deny to the internet present | {name}"))
        else:
            rows.append(("FAIL", n.id, f"no egress deny rule; implied allow-all egress stands | {name}"))
    return rows


def _bucket_takeover_project(project: str, inv, snap):
    """GCP-NET-44: each public zone's CNAME records that point at a claimable Cloud
    Storage host, judged against every bucket the scope listed (a record may point at
    another project's bucket). A zone with no record set listed is not established."""
    held = gcp_dns.bucket_names(snap)
    by_zone = gcp_dns.records_by_zone(inv)
    rows = []
    for z in inv.get("dns_zones", []):
        if not gcp_dns.is_public_zone(z):
            continue
        zname = gcp_dns.zone_name(z)
        recs = by_zone.get(gcp_dns.zone_key(z))
        if not recs:
            rows.append(("WARN", z.id, f"not established: Cloud Asset Inventory listed no "
                                       f"record set for the zone | {zname}"))
            continue
        judged = 0
        for r in recs:
            if str(G.prop(r, "type") or "").upper() != "CNAME":
                continue
            fqdn = str(G.prop(r, "name") or "").strip().rstrip(".").lower()
            for t in gcp_dns.targets(r):
                bucket = gcp_dns.claimable_bucket(t)
                if not bucket:
                    continue
                judged += 1
                if bucket in held:
                    rows.append(("PASS", r.id, f"points at bucket {bucket}, which a project "
                                               f"in this scope holds | {fqdn}"))
                else:
                    rows.append(("FAIL", r.id, f"points at Cloud Storage bucket {bucket}, "
                                               f"which no project in this scope holds. If no "
                                               f"one holds the name, anyone can create the "
                                               f"bucket and serve content on this name | {fqdn}"))
        if not judged:
            rows.append(("PASS", z.id, f"no record points at a claimable Cloud Storage "
                                       f"bucket host | {zname}"))
    return rows


CHECKS = {
    "GCP-NET-01": ("networks", _is_default_network),
    "GCP-NET-02": ("networks", _network_mode),
    "GCP-NET-03": ("firewalls", _port_from_internet(22, "SSH")),
    "GCP-NET-04": ("firewalls", _port_from_internet(3389, "RDP")),
    "GCP-NET-05": ("firewalls", _all_ports_from_internet),
    "GCP-NET-06": ("firewalls", _sensitive_from_internet),
    "GCP-NET-07": ("firewalls", _fw_logging),
    "GCP-NET-08": ("subnetworks", _flow_logs),
    "GCP-NET-09": ("subnetworks", _private_google_access),
    "GCP-NET-10": ("dns_zones", _dnssec),
    "GCP-NET-11": ("dns_zones", _dnssec_algorithms),
    "GCP-NET-13": ("target_https_proxies", _https_proxy_policy),
    "GCP-NET-14": ("ssl_policies", _ssl_policy),
    "GCP-NET-15": ("backend_services", _armor),
    "GCP-NET-16": ("security_policies", _adaptive),
    "GCP-NET-17": ("addresses", _unused_address),
    "GCP-NET-18": ("firewalls", _no_target_from_internet),
    "GCP-NET-19": ("firewalls", _egress_allow_all),
    "GCP-NET-20": ("firewalls", _default_rule_in_use),
    "GCP-NET-21": ("firewalls", _family_from_internet("database", DATABASE_PORTS)),
    "GCP-NET-22": ("firewalls", _family_from_internet("remote-administration", REMOTE_ADMIN_PORTS)),
    "GCP-NET-23": ("firewalls", _family_from_internet("Kubernetes", KUBERNETES_PORTS)),
    "GCP-NET-24": ("firewalls", _family_from_internet("container-daemon", CONTAINER_PORTS)),
    "GCP-NET-25": ("firewalls", _family_from_internet("mail/DNS", MAIL_DNS_PORTS)),
    "GCP-NET-26": ("firewalls", _family_from_internet("Windows/directory", WINDOWS_DIRECTORY_PORTS)),
    "GCP-NET-27": ("firewalls", _port_from_internet(80, "HTTP")),
    "GCP-NET-28": ("firewalls", _family_from_internet("admin-console", ADMIN_CONSOLE_PORTS)),
    "GCP-NET-29": ("firewalls", _flat_internal),
    "GCP-NET-30": ("firewall_policies", _policy_internet_ingress),
    "GCP-NET-31": ("routers", _nat_logging),
    "GCP-NET-33": ("forwarding_rules", _forwarding_sensitive_port),
    "GCP-NET-34": ("backend_services", _lb_logging),
    "GCP-NET-35": ("backend_services", _iap),
    "GCP-NET-36": ("target_ssl_proxies", _ssl_proxy_policy),
    "GCP-NET-37": ("ssl_policies", _ssl_policy_custom_ciphers),
    "GCP-NET-38": ("security_policies", _armor_cve_canary),
    "GCP-NET-39": ("security_policies", _armor_enforces),
    "GCP-NET-40": ("target_https_proxies", _quic),
    "GCP-NET-41": ("dns_zones", _zone_logging),
    "GCP-NET-42": ("networks", _peering_exports),
}
PROJECT_CHECKS = {
    "GCP-NET-12": (("networks", "dns_policies"), _dns_logging_project),
    "GCP-NET-32": (("forwarding_rules", "url_maps"), _http_front_end_project),
    "GCP-NET-43": (("networks", "firewalls"), _egress_deny_project),
    "GCP-NET-44": (("dns_zones", "dns_record_sets", "buckets"), _bucket_takeover_project),
}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
