"""engine/azure_federation — a federated credential is a workload-identity trust when it
could actually mint one (Kubernetes slice 3).

What these pin:
  * any audience counts, the sovereign token-exchange ones included: the minting side picks
    the token's audience, so a credential naming another one is a trust a workload has to
    ask for differently (the join marks it conditioned), never no trust at all. A
    credential with no audience cannot be presented and is dropped;
  * the subject is matched EXACTLY, and against the cluster's own issuer, case-insensitively
    on the issuer only;
  * an identity whose credentials could not be read contributes no trust (the caller
    reports that as NOT EVALUATED) — a gap never reads as "nothing trusts this";
  * a GitHub-style subject is carried but is not a Kubernetes trust.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import azure_federation as FED                                # noqa: E402

ISSUER = "https://oidc.example.invalid/cluster"
SUBJECT = "system:serviceaccount:app:wi"


def _rec(fics, **over):
    base = {"identity_id": "/subscriptions/s/resourceGroups/rg/providers/mi/mi-app",
            "name": "mi-app", "principal_id": "pid-wi", "client_id": "client-xyz",
            "fics": fics}
    base.update(over)
    return [base]


def _fic(**over):
    f = {"name": "k8s", "issuer": ISSUER, "subject": SUBJECT,
         "audiences": ["api://AzureADTokenExchange"]}
    f.update(over)
    return f


def test_a_token_exchange_credential_is_a_trust_on_the_identitys_object_id():
    (t,) = FED.trusts(_rec([_fic()]))
    assert (t.principal_id, t.issuer, t.subject) == ("pid-wi", ISSUER, SUBJECT)
    assert t.client_id == "client-xyz" and t.fic_name == "k8s" and t.is_kubernetes
    assert FED.by_principal(_rec([_fic()]))["pid-wi"] == [t]


@pytest.mark.parametrize("audiences", [["api://AKSIdentityBinding"],
                                       ["api://AzureADTokenExchange", "other"],
                                       ["api://AzureADTokenExchangeUSGov"],
                                       ["api://AzureADTokenExchangeChina"]])
def test_the_aks_binding_and_sovereign_audiences_count_too(audiences):
    (t,) = FED.trusts(_rec([_fic(audiences=audiences)]))
    assert set(t.audiences) == set(audiences)


@pytest.mark.parametrize("audiences", [["https://management.azure.com"], ["api://other"]])
def test_a_credential_for_another_audience_is_still_a_trust_and_names_it(audiences):
    """Entra accepts whatever audience the credential lists; the pod spec or the workflow
    chooses the token's. So this is a trust whose audience a workload must ask for."""
    (t,) = FED.trusts(_rec([_fic(audiences=audiences)]))
    assert t.audiences == tuple(audiences)


def test_a_credential_with_no_audience_is_not_a_trust():
    assert FED.trusts(_rec([_fic(audiences=[])])) == []


@pytest.mark.parametrize("over", [{"subject": ""}, {"issuer": ""}])
def test_a_credential_missing_its_issuer_or_subject_is_dropped(over):
    assert FED.trusts(_rec([_fic(**over)])) == []


def test_an_identity_whose_credentials_could_not_be_read_contributes_no_trust():
    recs = _rec([_fic()], gap="the federated credentials could not be read (403)")
    assert FED.trusts(recs) == [] and FED.by_principal(recs) == {}


def test_an_identity_with_no_object_id_is_skipped():
    assert FED.trusts(_rec([_fic()], principal_id="")) == []


def test_a_ci_subject_is_carried_but_is_not_a_kubernetes_trust():
    (t,) = FED.trusts(_rec([_fic(subject="repo:acme/app:ref:refs/heads/main")]))
    assert not t.is_kubernetes


# ── matching a service account ───────────────────────────────────────────────
def test_the_subject_must_match_exactly_and_the_issuer_case_insensitively():
    (t,) = FED.trusts(_rec([_fic()]))
    assert FED.match(t, ISSUER, SUBJECT)
    assert FED.match(t, ISSUER.upper(), SUBJECT), "an issuer differing only in case matches"
    assert not FED.match(t, ISSUER, SUBJECT.upper()), "the subject is case-sensitive"
    assert not FED.match(t, "https://oidc.other.invalid/cluster", SUBJECT)
    assert not FED.match(t, ISSUER, "system:serviceaccount:app:other")
    assert not FED.match(t, ISSUER, "system:serviceaccount:other:wi")


@pytest.mark.parametrize("issuer, subject", [(None, SUBJECT), (ISSUER, None), (None, None),
                                             ("", SUBJECT)])
def test_an_unknown_issuer_or_subject_never_matches(issuer, subject):
    (t,) = FED.trusts(_rec([_fic()]))
    assert not FED.match(t, issuer, subject)
