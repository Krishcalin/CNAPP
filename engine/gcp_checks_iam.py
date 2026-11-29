"""GCP identity checks: who holds what on the resource hierarchy, service accounts and
their keys, custom roles, API keys and the project's essential contacts.

Read from Cloud Asset Inventory: the IAM policies of organizations, folders and projects
(``resource_manager_iam``), service accounts and their IAM (``service_accounts``,
``service_account_iam``), user-managed keys (``service_account_keys``), ``custom_roles``,
``api_keys``, ``essential_contacts`` and ``projects``.

What these refuse to do: judge a member's humanity from its email (a group is a group; a
consumer account is one whose domain is a public identity provider's), invent an age when
CAI did not state ``validAfterTime``, or call a conditioned binding a plain one.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import PROJECT_TYPE, AssetRecord, Snapshot, bindings

SECTION = "GCP-IAM"

CONSUMER_DOMAINS = ("gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "yahoo.com",
                    "icloud.com", "protonmail.com", "proton.me", "aol.com", "live.com")
KEY_MAX_AGE_DAYS = 90
API_KEY_MAX_AGE_DAYS = 90
SA_USER_ROLES = ("roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator")
SA_ADMIN_ROLES = ("roles/iam.serviceAccountAdmin",)
KMS_ADMIN = "roles/cloudkms.admin"
KMS_CRYPTO = ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyEncrypter",
              "roles/cloudkms.cryptoKeyDecrypter")
#: More owners than this on one node is a FAIL (GCP-IAM-17).
OWNER_MAX_PRINCIPALS = 3
#: Roles that write IAM policy or role definitions on the hierarchy: holders can grant
#: themselves anything beneath, so they are owner-equivalent (GCP-IAM-23).
IAM_WRITE_ROLES = ("roles/resourcemanager.projectIamAdmin", "roles/resourcemanager.folderIamAdmin",
                   "roles/resourcemanager.organizationAdmin", "roles/iam.securityAdmin",
                   "roles/iam.roleAdmin", "roles/iam.organizationRoleAdmin")
#: Roles that mint a long-lived key for, or federate into, EVERY service account beneath
#: the node they are bound on (GCP-IAM-35); the two CIS roles are GCP-IAM-03's.
SA_CREDENTIAL_ROLES = ("roles/iam.serviceAccountKeyAdmin", "roles/iam.workloadIdentityUser",
                       "roles/iam.serviceAccountOpenIdTokenCreator")
#: Service-level administrative roles that inherit to every present and future project
#: when bound on an organization or folder (GCP-IAM-34; SHA REDIS_ROLE_USED_ON_ORG).
SERVICE_ADMIN_ROLES = ("roles/bigquery.admin", "roles/bigtable.admin", "roles/pubsub.admin",
                       "roles/redis.admin", "roles/redis.editor", "roles/redis.viewer",
                       "roles/storage.admin", "roles/spanner.admin", "roles/cloudsql.admin",
                       "roles/secretmanager.admin", "roles/cloudkms.admin", "roles/compute.admin",
                       "roles/container.admin")
#: Member types that are people, groups of people or whole directories (not workloads).
HUMAN_MEMBER_TYPES = ("user", "group", "domain", "principal", "principalSet")
#: An API target of this service admits every Google Cloud API (SHA API_KEY_APIS_UNRESTRICTED).
ALL_APIS_TARGET = "cloudapis.googleapis.com"
CONTACT_CATEGORIES = ("LEGAL", "SUSPENSION", "TECHNICAL")


# ── declarations ─────────────────────────────────────────────────────────────
_D = [
    G.define("GCP-IAM-01", SECTION, "CRITICAL", G.PUBLIC_DATA,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=allUsers --role=<ROLE>",
             "An organization, folder or project IAM policy grants a role to allUsers or "
             "allAuthenticatedUsers. Every principal on the internet (or any Google account "
             "at all) then holds that role on every resource under the node. A viewer role "
             "lists and reads them. An editor or owner role changes them. The attacker needs "
             "only a free Google account, or no account. This is the widest exposure a GCP "
             "estate can have. Everything lower in the hierarchy inherits it.",
             "Everything under the node is readable or writable by anyone, depending on the role.",
             ("List the bindings: gcloud projects get-iam-policy <PROJECT> --format=json and "
              "search for allUsers and allAuthenticatedUsers.",
              "Remove each public member: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=allUsers --role=<ROLE> (and allAuthenticatedUsers).",
              "Set the organization policy iam.allowedPolicyMemberDomains so a public member "
              "cannot be bound again, then re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-02", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud projects remove-iam-policy-binding <PROJECT> "
             "--member=serviceAccount:<SA> --role=roles/editor",
             "A service account holds a primitive role (owner or editor) or an Admin role on "
             "the project, folder or organization. A service account's token can be used "
             "by every workload that runs as it, by every principal that may impersonate "
             "it and by anyone who holds a leaked key. So an administrative grant to it is an "
             "administrative grant to all of those. The Compute Engine default service "
             "account has roles/editor by Google's own default. For that reason this is "
             "the most exploited misconfiguration that Google's threat reports record.",
             "If any workload or key tied to the account is compromised, the attacker has "
             "project-wide control.",
             ("For each binding, decide which API permissions the workload actually calls "
              "(Policy Analyzer / IAM recommender shows the used permissions).",
              "Replace the primitive or Admin role with the narrowest predefined role, or a "
              "custom role: gcloud projects add-iam-policy-binding ... --role=roles/<narrow>.",
              "Remove the broad binding: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=serviceAccount:<SA> --role=roles/editor, and set the organization "
              "policy iam.automaticIamGrantsForDefaultServiceAccounts to stop the default."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-03", SECTION, "HIGH", G.PRIV_USE,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=user:<USER> "
             "--role=roles/iam.serviceAccountUser",
             "A user or group holds roles/iam.serviceAccountUser or "
             "roles/iam.serviceAccountTokenCreator at the project, folder or organization "
             "level. At that level the role applies to EVERY service account under it. The "
             "holder can run code as any of them, or create tokens for any of them, including "
             "the ones that hold owner or editor. It is the usual privilege-escalation route "
             "from a developer identity to a project's most privileged service account. The "
             "service accounts' own policies do not show it.",
             "Any holder can act as every service account in scope, including privileged ones.",
             ("List who holds the two roles at the hierarchy level: gcloud projects "
              "get-iam-policy <PROJECT> --flatten=bindings --filter=bindings.role:iam.serviceAccount*",
              "Remove the hierarchy-level binding and grant the role on the specific service "
              "account instead: gcloud iam service-accounts add-iam-policy-binding <SA> "
              "--member=user:<USER> --role=roles/iam.serviceAccountUser.",
              "Re-run the scan; the finding clears when no hierarchy node carries the role."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-04", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=user:<USER>@gmail.com "
             "--role=<ROLE>",
             "An IAM binding on the hierarchy names a consumer account (gmail.com or another "
             "public identity provider) and not an identity in the organization's own "
             "Cloud Identity or Workspace domain. The organization's password policy, MFA "
             "enforcement, session controls, offboarding and audit do not apply to that "
             "identity. When the person leaves, the account stays. When the account is phished, "
             "the organization cannot reset it. Google's own guidance is to use corporate login "
             "credentials only, enforced with the iam.allowedPolicyMemberDomains constraint.",
             "A privileged identity is outside every control the organization applies to its own.",
             ("Identify each consumer member: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings[].members --filter=bindings.members:gmail.com",
              "Invite the person as a Cloud Identity user in the organization's domain and move "
              "the grant: gcloud projects add-iam-policy-binding <PROJECT> --member=user:<CORP> "
              "--role=<ROLE>, then remove the consumer binding.",
              "Enforce iam.allowedPolicyMemberDomains with the organization's customer id so a "
              "consumer account cannot be bound again."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-05", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> "
             "--role=roles/iam.serviceAccountAdmin",
             "One principal holds both roles/iam.serviceAccountAdmin and "
             "roles/iam.serviceAccountUser (or Token Creator) on the same hierarchy node. The "
             "first lets it create service accounts and grant them roles. The second lets it "
             "act as them. Together they are a complete escalation: create a service "
             "account, bind it owner, run as it. Separation of duties gives the two roles to "
             "different identities, so that no single compromised identity can do every step.",
             "A single identity can create and then use an owner-level service account.",
             ("List principals holding both roles at the node.",
              "Move service-account administration to a dedicated administrative group that "
              "holds no serviceAccountUser or TokenCreator role, and remove the overlap.",
              "Re-run the scan; the finding clears when no principal holds both."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-06", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> "
             "--role=roles/cloudkms.admin",
             "One principal holds roles/cloudkms.admin together with a Cloud KMS "
             "encrypter/decrypter role on the same hierarchy node. The admin role manages "
             "keys and their IAM. The crypto role uses them. A single identity that holds both "
             "can grant itself the use of every key and decrypt every CMEK-protected dataset, "
             "bucket and disk in scope. It can then remove the record of what it did. "
             "Separation of duties keeps key administration apart from key use.",
             "One identity can administer and use every encryption key in scope.",
             ("List principals holding both roles/cloudkms.admin and a cryptoKey* role.",
              "Split them: a key-administration group with roles/cloudkms.admin only, and "
              "workload identities with the crypto role on the specific keys they use.",
              "Remove the overlapping binding and re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-07", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud iam service-accounts keys delete <KEY_ID> --iam-account=<SA>",
             "A user-managed key exists for a service account. Attached identities and "
             "impersonation use Google-managed keys. A user-managed key is different. It is a "
             "long-lived credential file that exists in every place someone copied it to: a "
             "laptop, a CI secret, a repository. Google's threat reports list leaked and stolen "
             "service account keys among the leading causes of GCP compromise. The key keeps "
             "working until it is deleted, whatever happens to the person who created it.",
             "A portable, long-lived credential for the account exists outside Google's control.",
             ("List the keys: gcloud iam service-accounts keys list --iam-account=<SA> "
              "--managed-by=user.",
              "Move the workload to an attached identity (Compute, GKE Workload Identity, Cloud "
              "Run) or to Workload Identity Federation, then delete the key: gcloud iam "
              "service-accounts keys delete <KEY_ID> --iam-account=<SA>.",
              "Enforce the organization policy iam.disableServiceAccountKeyCreation so no new "
              "key can be created."),
             "service_account_keys", "list service account keys"),
    G.define("GCP-IAM-08", SECTION, "MEDIUM", G.CRED_ROTATION,
             "gcloud iam service-accounts keys create <NEW>.json --iam-account=<SA> "
             "&& gcloud iam service-accounts keys delete <OLD_KEY_ID> --iam-account=<SA>",
             f"A user-managed service account key is older than {KEY_MAX_AGE_DAYS} days. A key "
             "that is never rotated stays valid in every copy ever made of it. So a leak at "
             "any time in its life can be exploited today. Rotation limits how long a "
             "stolen key works. It also makes the team list where the key is really "
             "used, and that is how forgotten copies are found.",
             "A credential leaked at any time since creation still works.",
             ("Create a replacement key and deploy it to the workload: gcloud iam "
              "service-accounts keys create <NEW>.json --iam-account=<SA>.",
              "Delete the old key once the workload uses the new one: gcloud iam "
              "service-accounts keys delete <OLD_KEY_ID> --iam-account=<SA>.",
              "Prefer removing the key altogether (GCP-IAM-07) and automate rotation for the "
              "ones that must remain."),
             "service_account_keys", "list service account keys"),
    G.define("GCP-IAM-09", SECTION, "CRITICAL", G.PUBLIC_DATA,
             "gcloud iam service-accounts remove-iam-policy-binding <SA> --member=allUsers "
             "--role=<ROLE>",
             "A service account's own IAM policy grants a role to allUsers or "
             "allAuthenticatedUsers. With roles/iam.serviceAccountUser or TokenCreator, "
             "anyone can run as the account or create its tokens. With "
             "serviceAccountKeyAdmin, anyone can create a key for it. The account's grants "
             "on the project are then public grants, whatever the project policy says.",
             "Anyone can act as the service account and get all of its access.",
             ("Read the policy: gcloud iam service-accounts get-iam-policy <SA>.",
              "Remove the public member: gcloud iam service-accounts "
              "remove-iam-policy-binding <SA> --member=allUsers --role=<ROLE>.",
              "Rotate or delete the account's keys and review its audit log for use."),
             "service_account_iam", "read the IAM policies of service accounts"),
    G.define("GCP-IAM-10", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud iam roles update <ROLE> --project=<PROJECT> "
             "--remove-permissions=iam.serviceAccounts.actAs",
             "A custom role includes a permission that is enough for privilege escalation by "
             "itself: setting IAM policy on the hierarchy or on service accounts, creating "
             "service account keys, creating tokens, acting as service accounts, updating "
             "roles, or creating Deployment Manager deployments or Cloud Build builds that "
             "run as privileged default accounts. A custom role is usually created to be "
             "narrower than a predefined one. A custom role with an escalation permission is "
             "a predefined admin role with a different name, and it does not get the review "
             "that roles/owner would get.",
             "Holders of the custom role can escalate to the project's most privileged identities.",
             ("Read the role: gcloud iam roles describe <ROLE> --project=<PROJECT>.",
              "Remove the escalating permissions: gcloud iam roles update <ROLE> "
              "--project=<PROJECT> --remove-permissions=<PERMISSION>.",
              "Where a holder legitimately needs them, grant the specific predefined role on "
              "the specific resource instead."),
             "custom_roles", "list custom roles and their permissions"),
    G.define("GCP-IAM-11", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud services api-keys delete <KEY_ID>",
             "An API key exists in the project. API keys identify a project, not a "
             "principal. Anyone who holds the string gets the access, and there is no user to "
             "audit. Keys are often committed to code and put inside mobile and "
             "browser applications, where anyone can read them. Google recommends standard "
             "authentication (OAuth, service accounts) for every API that supports it. A key "
             "should exist only for the few APIs that require one, and it should be restricted.",
             "A project-wide bearer credential exists, and no identity control applies to it.",
             ("List the keys: gcloud services api-keys list --project=<PROJECT>.",
              "For each key, identify the application using it and move it to OAuth or a "
              "service account; delete the key: gcloud services api-keys delete <KEY_ID>.",
              "Where a key must remain, apply GCP-IAM-12 and GCP-IAM-13 (restrictions and "
              "rotation)."),
             "api_keys", "list API keys"),
    G.define("GCP-IAM-12", SECTION, "MEDIUM", G.LEAST_FUNC,
             "gcloud services api-keys update <KEY_ID> --api-target=service=<SERVICE> "
             "--allowed-referrers=<REFERRER>",
             "An API key has no API target restriction, no application restriction, or an "
             "application restriction that allows everything (a wildcard referrer or "
             "0.0.0.0/0). An unrestricted key leaked from a web page or a mobile binary can "
             "be used against every API the project has enabled, from anywhere. The cost "
             "and the data both belong to the project. If the key is restricted to the one API "
             "and the one origin it serves, a leak is a small problem and not a breach.",
             "A leaked key reaches every enabled API from anywhere.",
             ("Describe the key: gcloud services api-keys describe <KEY_ID>.",
              "Restrict it to the API it serves and the application that uses it: gcloud "
              "services api-keys update <KEY_ID> --api-target=service=<SERVICE> and the "
              "matching --allowed-referrers / --allowed-ips / --allowed-application option.",
              "Re-run the scan; the finding clears when both restriction kinds are set and "
              "neither allows everything."),
             "api_keys", "list API keys"),
    G.define("GCP-IAM-13", SECTION, "LOW", G.CRED_ROTATION,
             "gcloud services api-keys create --display-name=<NAME> && gcloud services "
             "api-keys delete <OLD_KEY_ID>",
             f"An API key is older than {API_KEY_MAX_AGE_DAYS} days. An API key cannot be "
             "limited to a principal or protected by MFA, so rotation is the only control on "
             "its lifetime. A key put inside a client years ago is still valid today for anyone "
             "who extracted it, and the project cannot know how many copies exist. Rotation "
             "limits that exposure. It also makes the team list where the key is used.",
             "A key leaked at any time since creation still works.",
             ("Create a replacement key with the same restrictions and deploy it.",
              "Delete the old key: gcloud services api-keys delete <OLD_KEY_ID>.",
              "Automate the rotation, or remove the key in favour of OAuth (GCP-IAM-11)."),
             "api_keys", "list API keys"),
    G.define("GCP-IAM-14", SECTION, "LOW", G.MONITOR,
             "gcloud essential-contacts create --email=<SECURITY@ORG> "
             "--notification-categories=SECURITY --project=<PROJECT>",
             "The project has no essential contact for the SECURITY notification category. "
             "Google sends abuse notices, vulnerability disclosures and security advisories "
             "about a project to its essential contacts. Without one, they go to the project "
             "owners' individual mailboxes or nowhere. The common case is a compromised project "
             "whose owner has left the company: a Google abuse notice is then not read for months.",
             "Security notices about the project may reach nobody.",
             ("Create a contact for the security team's shared mailbox: gcloud "
              "essential-contacts create --email=<SECURITY@ORG> "
              "--notification-categories=SECURITY --project=<PROJECT>.",
              "Prefer setting it once at the organization or folder, which every project "
              "inherits.",
              "Re-run the scan."),
             "essential_contacts", "list essential contacts"),
    # ── added from the IAM catalogue (opensource_dedup / commercial_controls / SHA) ──
    G.define("GCP-IAM-15", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=group:<GROUP> "
             "--role=roles/editor",
             "A user, group or domain holds the basic role roles/editor on an organization, "
             "folder or project. Editor has create, modify and delete permissions on "
             "nearly every service, including compute.instances.setMetadata (code execution "
             "on any instance), cloudfunctions.functions.create and run.services.create (run "
             "code as any service account the holder may act as) and storage.objects.delete. "
             "Google's own guidance is that basic roles are older than IAM and should not be "
             "used in production. If an editor is phished, the attacker has project-wide access "
             "with no further step. Service accounts that hold editor are reported by GCP-IAM-02.",
             "A compromised holder can read, change or destroy most resources under the node.",
             ("List the editor bindings: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings --filter=bindings.role:roles/editor.",
              "Replace each with the predefined roles the holder's tasks need (Policy Analyzer "
              "shows the permissions actually used), then remove the editor binding: gcloud "
              "projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> --role=roles/editor.",
              "Re-run the scan; the finding clears when no human principal holds editor."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-16", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud organizations remove-iam-policy-binding <ORG> --member=<MEMBER> "
             "--role=roles/owner",
             "roles/owner or roles/editor is bound on the ORGANIZATION or a FOLDER and not "
             "on a project. Everything below inherits a hierarchy grant. So the holder is owner "
             "or editor of every project under the node now, and of every project created there "
             "later, including projects whose own policies show no problem. An attacker who "
             "compromises one such identity needs no privilege escalation, because the "
             "organization-level binding already gives the whole estate. Service accounts with "
             "these roles are reported by GCP-IAM-02. This check reports people, groups and "
             "domains.",
             "One identity is owner or editor of every project under the node, present and future.",
             ("List the hierarchy-level basic roles: gcloud organizations get-iam-policy <ORG> "
              "--flatten=bindings --filter='bindings.role:(roles/owner OR roles/editor)' (and "
              "gcloud resource-manager folders get-iam-policy <FOLDER>).",
              "Grant roles/resourcemanager.organizationAdmin, folderAdmin or the specific "
              "service roles the administrators need, and remove the basic role: gcloud "
              "organizations remove-iam-policy-binding <ORG> --member=<MEMBER> --role=roles/owner.",
              "Keep owner at the project level, held by a group, for the projects that need it."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-17", SECTION, "MEDIUM", G.PRIV_ACCOUNTS,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> --role=roles/owner",
             f"More than {OWNER_MAX_PRINCIPALS} principals hold roles/owner on one organization, "
             "folder or project. Every owner can grant any role to anyone, change audit "
             "configuration and delete the node. So each owner is one more identity whose "
             "compromise alone is total compromise. The number of owners grows because "
             "nobody removes the previous team's grants. The extra owners are the ones with no "
             "current reason to hold the role, and their credentials get the least attention.",
             "Several identities each have total control of the node. If any one account is "
             "phished, the attacker can reach the whole node.",
             ("List the owners: gcloud projects get-iam-policy <PROJECT> --flatten=bindings "
              "--filter=bindings.role:roles/owner.",
              "Move ownership to one administrative group with a reviewed membership, and remove "
              "the individual owner bindings: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=<MEMBER> --role=roles/owner.",
              "Give the former owners the predefined roles their work needs."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-18", SECTION, "LOW", G.PRIV_ACCOUNTS,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member='deleted:<MEMBER>' "
             "--role=<ROLE>",
             "An IAM policy on the hierarchy still binds a role to a deleted principal (a member "
             "written deleted:user:..., deleted:serviceAccount:... or deleted:group:...). A "
             "deleted service account can be undeleted for 30 days (gcloud iam service-accounts "
             "undelete). As soon as it is, every binding kept here works again for whoever "
             "did the undelete. The binding also still counts against the policy's "
             "member limit, and every access review states wrongly who holds the role. Google "
             "never reuses the deleted identity's uid for a new principal, so the finding is "
             "about the inactive grant, not about two principals with the same name.",
             "An inactive grant works again if the principal is undeleted. Until then, reviews "
             "read the policy wrongly.",
             ("List the deleted members: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings[].members --filter=bindings.members:deleted.",
              "Remove each binding: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member='deleted:serviceAccount:<SA>?uid=<UID>' --role=<ROLE>.",
              "Re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-19", SECTION, "MEDIUM", G.AUTHZ,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=domain:<DOMAIN> "
             "--role=<ROLE>",
             "An IAM binding on the hierarchy grants a role to a whole domain (domain:example.com). "
             "Every account in that Google Workspace or Cloud Identity directory holds the role. "
             "That means every new employee from their first minute, every contractor given a "
             "mailbox, every shared or test account, and every account an attacker creates after "
             "phishing a Workspace administrator. A domain grant has no membership to review, "
             "because it covers the whole directory. Grant roles to groups whose membership "
             "someone is responsible for.",
             "Everyone in the directory, present and future, holds the role under the node.",
             ("List the domain members: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings[].members --filter=bindings.members:domain.",
              "Create a group for the people who need the role, grant it to the group and remove "
              "the domain binding: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=domain:<DOMAIN> --role=<ROLE>.",
              "Re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-20", SECTION, "LOW", G.PRIV_ACCOUNTS,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> --role=<ROLE> "
             "--condition=<CONDITION>",
             "A conditional IAM binding on the hierarchy carries a request.time expiry that has "
             "already passed, and the binding is still in the policy. An expired time-bound grant "
             "no longer authorises anything. But it is the grant most often made active again in "
             "a hurry by editing the timestamp. That edit is a single setIamPolicy, and reviews "
             "rarely tell it apart from routine cleanup. Removing the condition and not the "
             "binding makes a temporary grant permanent. Old conditional bindings also use up "
             "the 1,500-member policy limit and make the active grants hard to find among the "
             "expired ones.",
             "One edit makes an expired grant active or permanent, and the edit is not noticed.",
             ("List conditional bindings: gcloud projects get-iam-policy <PROJECT> --format=json "
              "and inspect bindings[].condition.expression for request.time.",
              "Remove each expired binding, naming its condition: gcloud projects "
              "remove-iam-policy-binding <PROJECT> --member=<MEMBER> --role=<ROLE> "
              "--condition=expression=<EXPR>,title=<TITLE>.",
              "Where access is still needed, grant it again with a new, short expiry and an owner."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-21", SECTION, "MEDIUM", G.PRIV_ACCOUNTS,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=serviceAccount:<SA> "
             "--role=<ROLE>",
             "A service account is disabled but still holds roles on the organization, folder or "
             "project. Disabling stops its tokens. It does not remove its grants. Anyone with "
             "iam.serviceAccounts.enable (roles/iam.serviceAccountAdmin, roles/editor, "
             "roles/owner) enables it again in one call and gets everything it held, including "
             "roles that were never reviewed again after the account stopped being used. A "
             "disabled, privileged service account is an unused identity that an attacker with "
             "a lesser role can turn on.",
             "Whoever enables the account again gets its full, unreviewed privilege.",
             ("List the disabled accounts: gcloud iam service-accounts list --project=<PROJECT> "
              "--filter=disabled:true.",
              "Remove their bindings: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=serviceAccount:<SA> --role=<ROLE>, then delete the account if it is not "
              "coming back: gcloud iam service-accounts delete <SA>.",
              "Re-run the scan."),
             "service_accounts", "list service accounts and their state"),
    G.define("GCP-IAM-22", SECTION, "LOW", G.PRIV_ACCOUNTS,
             "gcloud iam service-accounts disable <SA>",
             "An enabled service account holds no role on any organization, folder or project "
             "policy this scan read. An account with no grants is usually an account that nothing "
             "uses any more. Nobody rotates the keys of an unused identity, nobody reviews its "
             "impersonation grants and nobody reads its audit log. So a key leaked from an old "
             "repository works and nobody notices. Grants on individual resources "
             "(buckets, datasets, secrets) are not examined here, so the finding is a candidate "
             "to review for disabling, not proof that the account is unused.",
             "An identity with no owner and possibly working credentials is outside every review.",
             ("Check the account's recent use: gcloud policy-intelligence query-activity "
              "--activity-type=serviceAccountLastAuthentication --project=<PROJECT>.",
              "Disable it first (reversible): gcloud iam service-accounts disable <SA>; delete it "
              "after a waiting period: gcloud iam service-accounts delete <SA>.",
              "Where it is used through resource-level grants, record the owner and the grant."),
             "service_accounts", "list service accounts and their state"),
    G.define("GCP-IAM-23", SECTION, "MEDIUM", G.PRIV_USE,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> "
             "--role=roles/iam.securityAdmin",
             "A user, group or domain holds a role that writes IAM policy or role definitions on "
             "the hierarchy (roles/iam.securityAdmin, roles/resourcemanager.projectIamAdmin, "
             "folderIamAdmin, organizationAdmin, roles/iam.roleAdmin, organizationRoleAdmin). "
             "setIamPolicy on a node lets the holder bind roles/owner to themselves. "
             "iam.roles.update lets them add any permission to a custom role they already hold. "
             "So each of these roles is owner with one extra API call. They are often granted to "
             "platform teams as a lesser alternative to owner, and reviewed as if they were.",
             "The holder can grant themselves any role under the node in one call.",
             ("List the holders: gcloud projects get-iam-policy <PROJECT> --flatten=bindings "
              "--filter='bindings.role:(iam.securityAdmin OR projectIamAdmin OR roleAdmin)'.",
              "Keep the role on one administrative group with reviewed membership, and remove it "
              "from everyone else: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=<MEMBER> --role=<ROLE>.",
              "Alert on SetIamPolicy by these principals (the GCP-LOG-04 metric covers owner)."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-24", SECTION, "MEDIUM", G.AUTHZ,
             "gcloud projects remove-iam-policy-binding <PROJECT> "
             "--member=serviceAccount:<SA>@<OTHER_PROJECT>.iam.gserviceaccount.com --role=<ROLE>",
             "A project's IAM policy grants a role to a user-managed service account that belongs "
             "to a DIFFERENT project. The account is administered in its own project. That "
             "project's owners can create its keys, grant impersonation of it and attach it to "
             "workloads, and none of that appears in this project's policy or audit log. The "
             "other project may be a sandbox with weaker controls or a project outside the "
             "organization. If it is compromised, the attacker gets a role in this one. Google's "
             "service agents are excluded. They are Google-managed identities, not cross-project "
             "grants.",
             "This project is only as secure as another project, and nothing here shows it.",
             ("List the foreign service accounts: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings[].members --filter=bindings.members:iam.gserviceaccount.com and "
              "compare the account's project with this one.",
              "Create a service account in this project for the workload and grant it instead; "
              "remove the cross-project binding: gcloud projects remove-iam-policy-binding "
              "<PROJECT> --member=serviceAccount:<SA> --role=<ROLE>.",
              "Enforce iam.disableCrossProjectServiceAccountUsage (GCP-ORG-18) for attachments."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-25", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud iam service-accounts remove-iam-policy-binding <SA> --member=<MEMBER> "
             "--role=roles/owner",
             "A service account's own IAM policy grants roles/owner or roles/editor on the service "
             "account resource. On a service account, owner includes every iam.serviceAccounts.* "
             "permission: getAccessToken and signBlob (impersonate it), setIamPolicy (grant "
             "impersonation to others), and iam.serviceAccountKeys.create (create a long-lived "
             "key). So the holder fully controls the account and can give that control to "
             "others. The narrow roles (serviceAccountUser, TokenCreator) exist so that this "
             "does not have to be granted.",
             "The holder can impersonate the account, create its keys and grant others the same.",
             ("Read the policy: gcloud iam service-accounts get-iam-policy <SA>.",
              "Replace the basic role with the narrowest one the holder needs (serviceAccountUser "
              "to attach, TokenCreator to impersonate) and remove it: gcloud iam service-accounts "
              "remove-iam-policy-binding <SA> --member=<MEMBER> --role=roles/owner.",
              "Re-run the scan."),
             "service_account_iam", "read the IAM policies of service accounts"),
    G.define("GCP-IAM-26", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud iam service-accounts disable <PROJECT_NUMBER>-compute@developer.gserviceaccount.com",
             "A Google-created default service account (the Compute Engine "
             "<number>-compute@developer.gserviceaccount.com or the App Engine "
             "<project>@appspot.gserviceaccount.com account) is enabled. It is the identity "
             "every instance, function and Cloud Run service gets when none is chosen. "
             "In an organization without iam.automaticIamGrantsForDefaultServiceAccounts it holds "
             "roles/editor. An attacker who can create any workload in the project runs as it. "
             "Google's guidance is to disable the default accounts where nothing depends on them. "
             "An accidental attachment then fails, and does not succeed with editor.",
             "Any workload created without an explicit identity runs as a broadly privileged default.",
             ("Confirm nothing uses the account: gcloud compute instances list "
              "--filter='serviceAccounts.email:compute@developer' and the same for functions and "
              "Cloud Run.",
              "Disable it: gcloud iam service-accounts disable "
              "<PROJECT_NUMBER>-compute@developer.gserviceaccount.com.",
              "Where a workload needs it, give the workload a dedicated service account first."),
             "service_accounts", "list service accounts and their state"),
    G.define("GCP-IAM-27", SECTION, "HIGH", G.SHARED_CRED,
             "gcloud iam service-accounts keys delete <KEY_ID> --iam-account=<SA>",
             "A service account that holds roles/owner, roles/editor or an Admin role on the "
             "hierarchy also has an active user-managed key. The two findings together are an "
             "attack path. The key is a credential file that exists in every place it was copied "
             "to (a laptop, a CI secret, a repository). Whoever finds it is an administrator of "
             "the project, with no MFA, no device and no session to get past. This combination "
             "is the cause of most of the GCP compromises Google's threat reports attribute to "
             "leaked keys. Each of the two alone is a lesser finding.",
             "A single leaked file gives administrative control of the project.",
             ("List the account's keys: gcloud iam service-accounts keys list --iam-account=<SA> "
              "--managed-by=user.",
              "Move the workload to an attached identity or Workload Identity Federation and "
              "delete the key: gcloud iam service-accounts keys delete <KEY_ID> --iam-account=<SA>; "
              "if the key must stay, narrow the account's role (GCP-IAM-02).",
              "Enforce iam.disableServiceAccountKeyCreation (GCP-ORG-01) so none is created again."),
             "service_account_keys", "list service account keys"),
    G.define("GCP-IAM-28", SECTION, "LOW", G.CRED_ROTATION,
             "gcloud iam service-accounts keys delete <OLD_KEY_ID> --iam-account=<SA>",
             "A service account has more than one active user-managed key. A second key is "
             "usually left from a rotation that was only half done: the new key was created, "
             "but the old one was not deleted. So the credential that rotation was meant to "
             "remove is still valid in every place it was copied to. It can also be a key "
             "someone created for another purpose and forgot. Every extra active key is another "
             "long-lived credential for the same identity, with no owner and no list of "
             "where it is kept.",
             "Retired or forgotten credentials for the account remain valid.",
             ("List the keys with their creation times: gcloud iam service-accounts keys list "
              "--iam-account=<SA> --managed-by=user.",
              "Confirm the workload uses the newest key, then delete the others: gcloud iam "
              "service-accounts keys delete <OLD_KEY_ID> --iam-account=<SA>.",
              "Automate rotation so that deleting the old key is part of the same change."),
             "service_account_keys", "list service account keys"),
    G.define("GCP-IAM-29", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud services api-keys update <KEY_ID> --api-target=service=<SERVICE>",
             "An API key is bound to a service account (serviceAccountEmail is set) and carries "
             "no API target restriction. A bound key authenticates as the service account against "
             "every Google API the project has enabled. It has none of the controls a service "
             "account key has: no expiry policy, no key-upload block, no Workload Identity "
             "alternative. It is also the kind of string that gets put in client code. Google's own "
             "iam.managed.disableServiceAccountApiKeyCreation constraint allows such a key only "
             "when its API targets are non-empty and limited to an allowed set.",
             "Anyone who holds the bearer string acts as the service account, for every enabled API.",
             ("Describe the key: gcloud services api-keys describe <KEY_ID> and note "
              "serviceAccountEmail.",
              "Restrict it to the one API it serves: gcloud services api-keys update <KEY_ID> "
              "--api-target=service=<SERVICE>, or replace it with proper service account "
              "authentication and delete it: gcloud services api-keys delete <KEY_ID>.",
              "Enforce iam.managed.disableServiceAccountApiKeyCreation (GCP-ORG-40)."),
             "api_keys", "list API keys"),
    G.define("GCP-IAM-30", SECTION, "LOW", G.MONITOR,
             "gcloud essential-contacts create --email=<OPS@ORG> "
             "--notification-categories=LEGAL,SUSPENSION,TECHNICAL --project=<PROJECT>",
             "The project has no essential contact for one or more of the LEGAL, SUSPENSION and "
             "TECHNICAL categories (a contact subscribed to ALL counts). Google sends the notice "
             "that a project will soon be suspended for abuse or non-payment to the SUSPENSION "
             "contacts. It sends legal process and policy notices to LEGAL, and outage and "
             "deprecation notices to TECHNICAL. Without a contact, they go to project owners' "
             "mailboxes or nowhere. The common result is a production project suspended because "
             "the suspension warning went to an owner who had left. SECURITY is covered by "
             "GCP-IAM-14.",
             "Suspension, legal and technical notices about the project may reach nobody.",
             ("List the contacts: gcloud essential-contacts list --project=<PROJECT>.",
              "Create contacts for the missing categories on shared mailboxes: gcloud "
              "essential-contacts create --email=<OPS@ORG> "
              "--notification-categories=LEGAL,SUSPENSION,TECHNICAL --project=<PROJECT>.",
              "Prefer setting them once at the organization or folder, which projects inherit."),
             "essential_contacts", "list essential contacts"),
    G.define("GCP-IAM-31", SECTION, "LOW", G.MONITOR,
             "gcloud essential-contacts delete <CONTACT_ID> --project=<PROJECT>",
             "An essential contact is an address in a consumer domain (gmail.com or another "
             "public identity provider). Google's security, abuse and suspension notices about "
             "the project go to a mailbox the organization does not control, cannot read when the "
             "person is away or has left, cannot protect with its own MFA policy and cannot audit. "
             "If an intruder added the address, the intruder learns of an investigation first "
             "through it. The iam.allowedPolicyMemberDomains constraint does not cover "
             "contacts. essentialcontacts.allowedContactDomains (GCP-ORG-16) does.",
             "Notices about the project go outside the organization's control.",
             ("List the contacts: gcloud essential-contacts list --project=<PROJECT>.",
              "Create a contact on an organization mailbox for the same categories, then delete "
              "the consumer-domain one: gcloud essential-contacts delete <CONTACT_ID> "
              "--project=<PROJECT>.",
              "Enforce essentialcontacts.allowedContactDomains so one cannot be added again."),
             "essential_contacts", "list essential contacts"),
    G.define("GCP-IAM-32", SECTION, "LOW", G.MONITOR,
             "gcloud essential-contacts update <CONTACT_ID> --email=<WORKING_ADDRESS> "
             "--project=<PROJECT>",
             "An essential contact's validationState is INVALID. Google's last notification to the "
             "address was returned or rejected. The contact still appears configured in every "
             "listing and passes every check that a contact exists, but nothing sent to it "
             "arrives. So the project seems to have a security or suspension contact, but the "
             "contact has no effect. Mailboxes become invalid when people leave and distribution "
             "lists are retired. That is also the time when nobody is watching the project.",
             "Notices are being sent to an address that does not receive them.",
             ("List the contacts with their state: gcloud essential-contacts list "
              "--project=<PROJECT> --format='table(name,email,validationState)'.",
              "Change the contact to a working shared mailbox: gcloud essential-contacts update "
              "<CONTACT_ID> --email=<WORKING_ADDRESS> --project=<PROJECT>.",
              "Re-run the scan after Google's next notification validates it."),
             "essential_contacts", "list essential contacts"),
    G.define("GCP-IAM-33", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud iam roles update <ROLE> --project=<PROJECT> "
             "--remove-permissions=storage.buckets.setIamPolicy",
             "A custom role includes a resource-level setIamPolicy permission (storage.buckets."
             "setIamPolicy, cloudkms.cryptoKeys.setIamPolicy, secretmanager.secrets.setIamPolicy, "
             "pubsub.topics.setIamPolicy, bigquery.datasets.setIamPolicy, run.services."
             "setIamPolicy and the other permissions of this kind). The holder can grant themselves "
             "or anyone any role on every resource of that type they can reach. A bucket viewer "
             "becomes a bucket owner. A Cloud Run deployer makes a service public. A custom role "
             "is created to be narrower than a predefined one. One with setIamPolicy is an admin "
             "role that does not get the review the predefined admin role would get. The "
             "hierarchy and service-account forms are reported by GCP-IAM-10.",
             "Holders can grant themselves full access to every resource of the affected type.",
             ("Read the role: gcloud iam roles describe <ROLE> --project=<PROJECT>.",
              "Remove the setIamPolicy permissions: gcloud iam roles update <ROLE> "
              "--project=<PROJECT> --remove-permissions=<PERMISSION>.",
              "Where a holder must manage access to specific resources, grant the predefined "
              "admin role on those resources only."),
             "custom_roles", "list custom roles and their permissions"),
    G.define("GCP-IAM-34", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud organizations remove-iam-policy-binding <ORG> --member=<MEMBER> "
             "--role=roles/storage.admin",
             "A service-level administrative role (storage.admin, bigquery.admin, cloudsql.admin, "
             "secretmanager.admin, cloudkms.admin, compute.admin, container.admin, pubsub.admin, "
             "bigtable.admin, spanner.admin or a Memorystore Redis role) is bound on the "
             "ORGANIZATION or a FOLDER. Every project under it inherits the role, including the "
             "ones created after the grant. So the holder administers every bucket, database, "
             "secret or key in the estate from a binding no project's policy shows. Google's own "
             "detector reports Redis roles at this level. The same inheritance applies to all of them.",
             "One identity administers a whole service across every present and future project.",
             ("List the hierarchy-level service roles: gcloud organizations get-iam-policy <ORG> "
              "--flatten=bindings --filter=bindings.role:admin (and each folder).",
              "Grant the role on the projects that need it and remove the hierarchy binding: "
              "gcloud organizations remove-iam-policy-binding <ORG> --member=<MEMBER> --role=<ROLE>.",
              "Re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-35", SECTION, "HIGH", G.PRIV_USE,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=<MEMBER> "
             "--role=roles/iam.serviceAccountKeyAdmin",
             "A user, group or domain holds roles/iam.serviceAccountKeyAdmin, "
             "roles/iam.workloadIdentityUser or roles/iam.serviceAccountOpenIdTokenCreator on "
             "an organization, folder or project. At that level the role applies to EVERY service "
             "account under it. Key Admin creates a long-lived key for any of them (the "
             "iam.serviceAccountKeys.create primitive). The other two create tokens as any of "
             "them. It is the same escalation GCP-IAM-03 reports for serviceAccountUser and "
             "TokenCreator, through the roles CIS does not name. A Key Admin also leaves a "
             "credential that still works after the grant is removed.",
             "Any holder can obtain credentials for every service account in scope, including "
             "privileged ones.",
             ("List the holders: gcloud projects get-iam-policy <PROJECT> --flatten=bindings "
              "--filter='bindings.role:(serviceAccountKeyAdmin OR workloadIdentityUser OR "
              "serviceAccountOpenIdTokenCreator)'.",
              "Remove the hierarchy-level binding and grant the role on the specific service "
              "account instead: gcloud iam service-accounts add-iam-policy-binding <SA> "
              "--member=<MEMBER> --role=<ROLE>.",
              "Audit the keys created while the grant existed: gcloud iam service-accounts keys list."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-IAM-36", SECTION, "LOW", G.PRIV_ACCOUNTS,
             "gcloud projects remove-iam-policy-binding <PROJECT> --member=user:<USER> --role=<ROLE>",
             "A privileged role (roles/owner, roles/editor, an Admin role or an IAM-writing role) "
             "is bound directly to an individual user account and not to a group. Direct "
             "grants do not go through the joiner-mover-leaver process that group membership "
             "follows. When the person changes team, the grant stays. When they leave, it stays "
             "until someone finds it. No group owner reviews it. Access reviews that check groups "
             "never see it. So these grants stay the longest after they are no longer needed, "
             "and that is when the account behind them is watched the least.",
             "A privileged grant is outside the membership process that would revoke it.",
             ("List the direct user grants: gcloud projects get-iam-policy <PROJECT> "
              "--flatten=bindings[].members --filter=bindings.members:user.",
              "Add the user to the group that holds the role (or create one with an owner) and "
              "remove the direct binding: gcloud projects remove-iam-policy-binding <PROJECT> "
              "--member=user:<USER> --role=<ROLE>.",
              "Re-run the scan."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
]
DEFS = {d.id: d for d in _D}


# ── record checks ─────────────────────────────────────────────────────────────
def _public_binding(rec: AssetRecord) -> Tuple[str, str]:
    pub = G.public_roles(rec.iam)
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    if pub:
        return "FAIL", "public member: " + ", ".join(f"{m} as {r}" for r, m in pub)
    return "PASS", "no public member"


#: The one Google-managed service agent Google's documentation says is granted Editor by
#: default, read on 2026-11-29. Addresses are written without a scheme: they are
#: citations, and nothing here fetches them.
#:   * Compute Engine, "Service accounts", section "Google APIs Service Agent": "all
#:     projects enabled with Compute Engine come with a Google APIs Service Agent,
#:     identifiable using the email: PROJECT_NUMBER@cloudservices.gserviceaccount.com" and
#:     "By default, this service agent is automatically granted the project editor role
#:     on the project".
#:   * IAM, "Service agents" reference table: "Google APIs Service Agent",
#:     "PROJECT_NUMBER@cloudservices.gserviceaccount.com", "Editor (Legacy)
#:     (roles/editor)", "Granted on the project". No other row of that table names
#:     roles/editor.
GOOGLE_APIS_AGENT_SOURCE = (
    "docs.cloud.google.com/compute/docs/access/service-accounts (section \"Google APIs "
    "Service Agent\") and docs.cloud.google.com/iam/docs/service-agents, read 2026-11-29")
_GOOGLE_APIS_AGENT_DOMAIN = "cloudservices.gserviceaccount.com"
_GOOGLE_APIS_AGENT_ROLE = "roles/editor"


def google_apis_service_agent(project_number: str) -> Optional[str]:
    """The Google APIs Service Agent of the project with this NUMBER, in the address form
    Google documents; None when ``project_number`` is not a number."""
    n = str(project_number or "")
    return f"{n}@{_GOOGLE_APIS_AGENT_DOMAIN}" if n.isdigit() else None


def _agent_shaped(email: str) -> bool:
    """Some project's Google APIs Service Agent, by the whole documented form: a number,
    then the documented domain. Used only where the record does not say which project it
    is, to tell "cannot be established" from a plain failure."""
    local, _at, domain = str(email).partition("@")
    return local.isdigit() and domain == _GOOGLE_APIS_AGENT_DOMAIN


def _sa_admin(rec: AssetRecord) -> Tuple[str, str]:
    """GCP-IAM-02. One grant is Google's own and is not failed: roles/editor to the
    project's own Google APIs Service Agent, on that project's policy
    (``GOOGLE_APIS_AGENT_SOURCE``; review 2026-11-22, K-8). The address is compared whole,
    against the number of the project the record belongs to. So another project's agent, a
    look-alike, the same agent with another role or at a folder or organization, and the
    user-managed Compute Engine and App Engine default accounts are all failures, as
    before. A project record that does not state its number cannot say whose agent it is:
    that is WARN, never INFO."""
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    is_project = rec.asset_type == PROJECT_TYPE
    own_agent = google_apis_service_agent(rec.project) if is_project else None
    bad, default, unknown = [], [], []
    for role, m, _c in bindings(rec.iam):
        if not (m.startswith("serviceAccount:") and G.is_admin_role(role)):
            continue
        email = G.member_email(m)
        if role == _GOOGLE_APIS_AGENT_ROLE and own_agent is not None and email == own_agent:
            default.append(email)
        elif role == _GOOGLE_APIS_AGENT_ROLE and is_project and own_agent is None \
                and _agent_shaped(email):
            unknown.append(email)
        else:
            bad.append((role, email))
    granted = (f"the Google APIs Service Agent {', '.join(sorted(set(default)))} holds "
               f"{_GOOGLE_APIS_AGENT_ROLE} on its own project, which Google grants by "
               f"default ({GOOGLE_APIS_AGENT_SOURCE})") if default else ""
    unsettled = (f"{', '.join(sorted(set(unknown)))} holds {_GOOGLE_APIS_AGENT_ROLE} and has "
                 f"the form of a Google APIs Service Agent, but the record does not state "
                 f"the project number, so whether it is this project's agent (Google's "
                 f"default grant) is not established") if unknown else ""
    if bad:
        message = "service accounts with administrative roles: " + ", ".join(
            f"{email} as {role}" for role, email in bad)
        if unsettled:
            message += ". " + unsettled[0].upper() + unsettled[1:]
        if granted:
            message += ". Not counted: " + granted
        return "FAIL", message
    if unsettled:
        return "WARN", unsettled
    if granted:
        return "INFO", granted + "; no other service account holds a primitive or Admin role"
    return "PASS", "no service account holds a primitive or Admin role"


def _sa_user_at_node(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = [(role, m) for role, m, _c in bindings(rec.iam)
           if role in SA_USER_ROLES and not m.startswith("serviceAccount:")]
    if bad:
        return "FAIL", "hierarchy-level grants: " + ", ".join(f"{m} as {role}" for role, m in bad)
    return "PASS", "no user or group holds serviceAccountUser/TokenCreator at this node"


def _consumer_accounts(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({m for _r, m, _c in bindings(rec.iam)
                  if m.startswith("user:") and
                  m.rsplit("@", 1)[-1].lower() in CONSUMER_DOMAINS})
    if bad:
        return "FAIL", "consumer accounts bound: " + ", ".join(bad)
    return "PASS", "every user member is in a non-consumer domain"


def _holds_both(rec: AssetRecord, first, second) -> List[str]:
    held: Dict[str, set] = {}
    for role, m, _c in bindings(rec.iam):
        held.setdefault(m, set()).add(role)
    return sorted(m for m, roles in held.items()
                  if roles & set(first) and roles & set(second))


def _sa_sod(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    both = _holds_both(rec, SA_ADMIN_ROLES, SA_USER_ROLES)
    if both:
        return "FAIL", "hold both serviceAccountAdmin and a use role: " + ", ".join(both)
    return "PASS", "service-account administration and use are held by different principals"


def _kms_sod(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    both = _holds_both(rec, (KMS_ADMIN,), KMS_CRYPTO)
    if both:
        return "FAIL", "hold both cloudkms.admin and a crypto role: " + ", ".join(both)
    return "PASS", "KMS administration and key use are held by different principals"


def _user_managed_key(rec: AssetRecord) -> Tuple[str, str]:
    kind = str(G.prop(rec, "keyType") or "")
    if not kind:
        return "WARN", "keyType not stated"
    if kind == "USER_MANAGED":
        return "FAIL", "user-managed key" + (" (disabled)" if G.prop(rec, "disabled") else "")
    return "PASS", f"{kind.lower().replace('_', '-')} key"


def _make_key_age(collected_at_of):
    def _key_age(rec: AssetRecord) -> Tuple[str, str]:
        if str(G.prop(rec, "keyType") or "") != "USER_MANAGED":
            return "PASS", "not a user-managed key"
        days = G.age_days(str(G.prop(rec, "validAfterTime") or ""), collected_at_of())
        if days is None:
            return "WARN", "key age cannot be established (validAfterTime or collection time unknown)"
        if days > KEY_MAX_AGE_DAYS:
            return "FAIL", f"key is {int(days)} days old"
        return "PASS", f"key is {int(days)} days old"
    return _key_age


ESCALATING_PERMISSIONS = {
    "resourcemanager.projects.setIamPolicy", "resourcemanager.folders.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy", "iam.serviceAccounts.setIamPolicy",
    "iam.serviceAccountKeys.create", "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.actAs",
    "iam.roles.update", "iam.roles.create", "deploymentmanager.deployments.create",
    "cloudbuild.builds.create", "orgpolicy.policy.set", "storage.hmacKeys.create",
    "serviceusage.apiKeys.create", "serviceusage.apiKeys.list",
}


def _custom_role_escalates(rec: AssetRecord) -> Tuple[str, str]:
    perms = G.prop(rec, "includedPermissions")
    if perms is None:
        return "WARN", "includedPermissions not stated"
    if G.prop(rec, "deleted"):
        return "PASS", "role is deleted"
    bad = sorted(set(str(p) for p in perms) & ESCALATING_PERMISSIONS)
    if bad:
        return "FAIL", "escalating permissions: " + ", ".join(bad)
    return "PASS", "no escalating permission"


def _api_key_exists(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "deleteTime"):
        return "PASS", "key is deleted"
    return "FAIL", "API key exists"


#: The widest IP allowlist a server key may carry and still count as a restriction, as a
#: prefix length per address family: the UNION of its ranges may hold no more addresses
#: than one such block (R-72). A /16 of IPv4 (the old class B) and a /48 of IPv6 (RFC 6177's
#: end-site assignment) are the largest blocks one site is normally given. A wider union
#: is not "our egress addresses": it takes in other organisations' space, a hosting
#: provider's customers among them, and any of them can rent an address inside it. The
#: union is what matters, because 0.0.0.0/1 + 128.0.0.0/1 is the whole internet in two
#: entries none of which is /0.
API_KEY_IP_WIDEST = {4: 16, 6: 48}


def ip_allowlist_problem(ips) -> Tuple[Optional[str], List[str]]:
    """(why the allowlist is not a restriction, or None; the entries that are not an
    address or a range). Judged on the union of the ranges per address family."""
    nets: Dict[int, list] = {4: [], 6: []}
    unread: List[str] = []
    for raw in ips or ():
        x = str(raw).strip()
        if x == "*":
            return "admits every address", unread
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            unread.append(x)
            continue
        nets[n.version].append(n)
    for version, members in nets.items():
        if not members:
            continue
        if G.internet_covering([str(n) for n in members]):
            return f"IPv{version} ranges {', '.join(map(str, members))} together admit every address", unread
        total = sum(n.num_addresses for n in ipaddress.collapse_addresses(members))
        widest = API_KEY_IP_WIDEST[version]
        if total > 2 ** ((32 if version == 4 else 128) - widest):
            return (f"IPv{version} ranges admit {total} addresses, more than one /{widest}: not a "
                    f"restriction to one site's addresses", unread)
    return None, unread


def _api_key_restricted(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "deleteTime"):
        return "PASS", "key is deleted"
    restr = G.prop(rec, "restrictions")
    if restr is None:
        return "FAIL", "no restrictions at all"
    targets = restr.get("apiTargets") or []
    app = {k: v for k, v in restr.items() if k.endswith("KeyRestrictions")}
    problems = []
    unread: List[str] = []
    if not targets:
        problems.append("no API target restriction")
    elif any(str((t or {}).get("service") or "") == ALL_APIS_TARGET for t in targets):
        problems.append(f"API target {ALL_APIS_TARGET} admits every Google Cloud API")
    if not app:
        problems.append("no application restriction")
    for kind, v in app.items():
        values = []
        for key in ("allowedReferrers", "allowedApplications", "allowedBundleIds"):
            values += [str(x) for x in (v or {}).get(key) or []]
        if any(x in ("*", "*/*", "http://*/*", "https://*/*") or x.startswith("*/")
               for x in values):
            problems.append(f"{kind} admits everything")
        ips = (v or {}).get("allowedIps") or []
        if ips:
            why, bad = ip_allowlist_problem(ips)
            unread += bad
            if why:
                problems.append(f"{kind} allowedIps {why}")
    if problems:
        return "FAIL", "; ".join(problems)
    if unread:
        return "WARN", (f"allowedIps entries not understood as an address or a range: "
                        f"{', '.join(unread)}; whether the restriction holds is not established")
    return "PASS", "API target and application restrictions set"


def _make_api_key_age(collected_at_of):
    def _api_key_age(rec: AssetRecord) -> Tuple[str, str]:
        if G.prop(rec, "deleteTime"):
            return "PASS", "key is deleted"
        days = G.age_days(str(G.prop(rec, "createTime") or ""), collected_at_of())
        if days is None:
            return "WARN", "key age cannot be established (createTime or collection time unknown)"
        if days > API_KEY_MAX_AGE_DAYS:
            return "FAIL", f"key is {int(days)} days old"
        return "PASS", f"key is {int(days)} days old"
    return _api_key_age


# ── members ──────────────────────────────────────────────────────────────────
def _member_type(member: str) -> str:
    """``user`` / ``group`` / ``domain`` / ``serviceAccount`` / ``deleted`` / ``principal`` /
    ``principalSet``; a bare member (allUsers) is its own type."""
    m = str(member)
    if m.startswith("principalSet://"):
        return "principalSet"
    if m.startswith("principal://"):
        return "principal"
    return m.split(":", 1)[0] if ":" in m else m


def _is_human(member: str) -> bool:
    """A person, a group of people, a directory or a federated principal: anything that is
    not a service account, a deleted principal or the public."""
    return _member_type(member) in HUMAN_MEMBER_TYPES


def _is_service_agent(email: str) -> bool:
    """Google-managed identities: ``service-<n>@<svc>.iam.gserviceaccount.com``,
    ``<n>@cloudservices.gserviceaccount.com``, the default accounts, and any address not
    in a ``<project-id>.iam.gserviceaccount.com`` domain."""
    e = str(email or "").lower()
    if "@" not in e:
        return True
    local, domain = e.rsplit("@", 1)
    if not domain.endswith(".iam.gserviceaccount.com"):
        return True
    if local.startswith("service-") and local[len("service-"):].isdigit():
        return True
    return domain.startswith("gcp-sa-") or local.isdigit()


def _sa_project_id(email: str) -> str:
    """The project id a user-managed service account lives in, from its address."""
    domain = str(email or "").rsplit("@", 1)[-1].lower()
    return domain[:-len(".iam.gserviceaccount.com")] \
        if domain.endswith(".iam.gserviceaccount.com") else ""


_TIME_BOUND = re.compile(r"request\.time\s*<=?\s*timestamp\(\s*[\"']([^\"']+)[\"']\s*\)")


def _is_hierarchy_root(rec: AssetRecord) -> bool:
    """An organization or folder node (no project) rather than a project node."""
    return not rec.project


# ── record checks on the hierarchy's IAM policies ────────────────────────────
def _editor_to_humans(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({m for role, m, _c in bindings(rec.iam) if role == "roles/editor" and _is_human(m)})
    if bad:
        return "FAIL", "roles/editor held by: " + ", ".join(bad)
    return "PASS", "no user, group or domain holds roles/editor"


def _basic_role_at_root(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    if not _is_hierarchy_root(rec):
        return "PASS", "project node; owner and editor here are judged by GCP-IAM-15/17/36"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam)
                  if role in G.PRIMITIVE_ROLES and not m.startswith("serviceAccount:")})
    if bad:
        return "FAIL", "basic roles at the organization/folder level: " + ", ".join(bad)
    return "PASS", "no owner or editor bound at this organization/folder node"


def _too_many_owners(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    owners = sorted({m for role, m, _c in bindings(rec.iam)
                     if role == "roles/owner" and not m.startswith("deleted:")})
    if len(owners) > OWNER_MAX_PRINCIPALS:
        return "FAIL", f"{len(owners)} owners (limit {OWNER_MAX_PRINCIPALS}): " + ", ".join(owners)
    return "PASS", f"{len(owners)} owner(s)"


def _deleted_members(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam) if m.startswith("deleted:")})
    if bad:
        return "FAIL", "bindings to deleted principals: " + ", ".join(bad)
    return "PASS", "no binding to a deleted principal"


def _domain_members(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam) if m.startswith("domain:")})
    if bad:
        return "FAIL", "whole-domain grants: " + ", ".join(bad)
    return "PASS", "no role is granted to a whole domain"


def _make_expired_conditions(collected_at_of):
    def _expired_conditions(rec: AssetRecord) -> Tuple[str, str]:
        if not rec.iam:
            return "WARN", "IAM policy not stated by Cloud Asset Inventory"
        timed = []
        for role, m, cond in bindings(rec.iam):
            expr = str((cond or {}).get("expression") or "")
            for stamp in _TIME_BOUND.findall(expr):
                timed.append((role, m, stamp))
        if not timed:
            return "PASS", "no time-bound conditional binding"
        now = collected_at_of()
        if not now:
            return "WARN", "time-bound bindings exist but the collection time is unknown"
        expired = []
        for role, m, stamp in timed:
            days = G.age_days(stamp, now)
            if days is None:
                return "WARN", f"cannot read the expiry {stamp!r} on {m} as {role}"
            if days > 0:
                expired.append(f"{m} as {role} (expired {int(days)} days ago)")
        if expired:
            return "FAIL", "expired conditional bindings still present: " + ", ".join(sorted(expired))
        return "PASS", f"{len(timed)} time-bound binding(s), none expired"
    return _expired_conditions


def _iam_write_to_humans(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam)
                  if role in IAM_WRITE_ROLES and _is_human(m)})
    if bad:
        return "FAIL", "IAM-writing roles held by: " + ", ".join(bad)
    return "PASS", "no user, group or domain holds an IAM-writing role"


def _make_cross_project_sa(project_ids_of):
    def _cross_project_sa(rec: AssetRecord) -> Tuple[str, str]:
        if not rec.iam:
            return "WARN", "IAM policy not stated by Cloud Asset Inventory"
        if _is_hierarchy_root(rec):
            return "PASS", ("organization/folder node; a service account bound here is judged "
                            "by GCP-IAM-02 and GCP-IAM-34")
        sas = sorted({(role, G.member_email(m)) for role, m, _c in bindings(rec.iam)
                      if m.startswith("serviceAccount:") and not _is_service_agent(G.member_email(m))})
        if not sas:
            return "PASS", "no user-managed service account is bound"
        own = str(project_ids_of().get(rec.project) or "")
        if not own:
            return "WARN", "the project's id is not established, so the accounts' home cannot be compared"
        known = set(project_ids_of().values())
        foreign = []
        for role, email in sas:
            home = _sa_project_id(email)
            if home and home != own.lower():
                where = "in scope" if home in known else "not visible in this scan"
                foreign.append(f"{email} as {role} (home project {home}, {where})")
        if foreign:
            return "FAIL", "cross-project service accounts: " + ", ".join(sorted(foreign))
        return "PASS", "every bound user-managed service account lives in this project"
    return _cross_project_sa


def _service_admin_at_root(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    if not _is_hierarchy_root(rec):
        return "PASS", "project node; service administration at the project level is ordinary use"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam) if role in SERVICE_ADMIN_ROLES})
    if bad:
        return "FAIL", "service-level admin roles at the organization/folder level: " + ", ".join(bad)
    return "PASS", "no service-level admin role bound at this organization/folder node"


def _sa_credential_roles_at_node(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam)
                  if role in SA_CREDENTIAL_ROLES and _is_human(m)})
    if bad:
        return "FAIL", "hierarchy-level credential roles: " + ", ".join(bad)
    return "PASS", "no user or group holds a key-admin or federated-impersonation role at this node"


def _privileged_direct_to_user(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam)
                  if m.startswith("user:") and (G.is_admin_role(role) or role in IAM_WRITE_ROLES)})
    if bad:
        return "FAIL", "privileged roles bound directly to users: " + ", ".join(bad)
    return "PASS", "no privileged role is bound directly to an individual user"


# ── record checks on service accounts, keys, contacts, roles ─────────────────
def _sa_own_policy_basic_role(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = sorted({f"{m} as {role}" for role, m, _c in bindings(rec.iam) if role in G.PRIMITIVE_ROLES})
    if bad:
        return "FAIL", "basic roles on the service account itself: " + ", ".join(bad)
    return "PASS", "no basic role on the service account's own policy"


def _default_sa_enabled(rec: AssetRecord) -> Tuple[str, str]:
    email = str(G.prop(rec, "email") or "")
    if not email:
        return "WARN", "email not stated"
    if not G.is_default_service_account(email):
        return "PASS", "not a default service account"
    if G.prop(rec, "disabled"):
        return "PASS", "default service account is disabled"
    return "FAIL", f"default service account {email} is enabled"


def _api_key_bound_to_sa(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "deleteTime"):
        return "PASS", "key is deleted"
    sa = str(G.prop(rec, "serviceAccountEmail") or "")
    if not sa:
        return "PASS", "not bound to a service account"
    targets = (G.prop(rec, "restrictions", default={}) or {}).get("apiTargets") or []
    if not targets or any(str((t or {}).get("service") or "") == ALL_APIS_TARGET for t in targets):
        return "FAIL", f"bound to {sa} with no API target restriction"
    return "PASS", f"bound to {sa}, restricted to {len(targets)} API target(s)"


def _consumer_contact(rec: AssetRecord) -> Tuple[str, str]:
    email = str(G.prop(rec, "email") or "")
    if not email or "@" not in email:
        return "WARN", "contact email not stated"
    if email.rsplit("@", 1)[-1].lower() in CONSUMER_DOMAINS:
        return "FAIL", f"contact {email} is in a consumer domain"
    return "PASS", "contact is in a non-consumer domain"


def _contact_validation(rec: AssetRecord) -> Tuple[str, str]:
    state = str(G.prop(rec, "validationState") or "")
    if not state or state == "VALIDATION_STATE_UNSPECIFIED":
        return "WARN", "validationState not stated"
    if state == "INVALID":
        return "FAIL", f"contact {G.prop(rec, 'email') or rec.name} is INVALID (notifications bounce)"
    return "PASS", f"contact validation {state}"


def _custom_role_resource_setiam(rec: AssetRecord) -> Tuple[str, str]:
    perms = G.prop(rec, "includedPermissions")
    if perms is None:
        return "WARN", "includedPermissions not stated"
    if G.prop(rec, "deleted"):
        return "PASS", "role is deleted"
    bad = sorted(str(p) for p in perms
                 if str(p).endswith(".setIamPolicy") and str(p) not in ESCALATING_PERMISSIONS)
    if bad:
        return "FAIL", "resource-level setIamPolicy permissions: " + ", ".join(bad)
    return "PASS", "no resource-level setIamPolicy permission"


# The collection time and the project ids are per snapshot, so the checks that need
# them are bound at evaluate time.
_COLLECTED_AT = {"value": 0.0}
_PROJECT_IDS: Dict[str, str] = {}


def _collected_at() -> float:
    return _COLLECTED_AT["value"]


def _project_ids() -> Dict[str, str]:
    return _PROJECT_IDS


def bind(snap: Snapshot) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs, so the age checks judge
    against the snapshot's collection time rather than today's, and the cross-project
    check knows which project id each project number is."""
    _COLLECTED_AT["value"] = float(snap.collected_at or 0.0)
    _PROJECT_IDS.clear()
    _PROJECT_IDS.update({str(k): str(v) for k, v in (snap.project_ids or {}).items()})


# ── project checks ───────────────────────────────────────────────────────────
def _security_contact(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    contacts = inv.get("essential_contacts", []) + inv.get("_hierarchy", [])
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    sec = [c for c in contacts
           if "SECURITY" in [str(x) for x in (G.prop(c, "notificationCategorySubscriptions") or [])]
           or "ALL" in [str(x) for x in (G.prop(c, "notificationCategorySubscriptions") or [])]]
    if sec:
        return [("PASS", resource, f"{len(sec)} SECURITY contact(s) | project {project}")]
    return [("FAIL", resource, f"no essential contact for SECURITY | project {project}")]


def _other_contacts(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    contacts = inv.get("essential_contacts", []) + inv.get("_hierarchy", [])
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    covered = set()
    for c in contacts:
        cats = {str(x) for x in (G.prop(c, "notificationCategorySubscriptions") or [])}
        covered |= set(CONTACT_CATEGORIES) if "ALL" in cats else cats
    missing = [c for c in CONTACT_CATEGORIES if c not in covered]
    if missing:
        return [("FAIL", resource,
                 f"no essential contact for {', '.join(missing)} | project {project}")]
    return [("PASS", resource, f"LEGAL, SUSPENSION and TECHNICAL contacts present | project {project}")]


def _bound_sa_emails(inv) -> set:
    """Every service account email bound on the project's own IAM policy or on an
    organization/folder policy in scope."""
    out = set()
    for r in inv.get("resource_manager_iam", []) + inv.get("_hierarchy", []):
        if r.iam:
            out |= {G.member_email(m).lower() for _role, m, _c in bindings(r.iam)
                    if m.startswith("serviceAccount:")}
    return out


def _sa_roles(inv) -> Dict[str, set]:
    out: Dict[str, set] = {}
    for r in inv.get("resource_manager_iam", []) + inv.get("_hierarchy", []):
        for role, m, _c in bindings(r.iam):
            if m.startswith("serviceAccount:"):
                out.setdefault(G.member_email(m).lower(), set()).add(role)
    return out


def _project_iam_stated(project: str, inv) -> bool:
    return any(r.iam for r in inv.get("resource_manager_iam", []) if r.project == project)


def _disabled_sa_bound(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    disabled = sorted(str(G.prop(r, "email") or "").lower()
                      for r in inv.get("service_accounts", []) if G.prop(r, "disabled"))
    disabled = [e for e in disabled if e]
    if not disabled:
        return [("PASS", resource, f"no disabled service account | project {project}")]
    if not _project_iam_stated(project, inv):
        return [("WARN", resource,
                 f"{len(disabled)} disabled service account(s) but the project's IAM policy is "
                 f"not stated | project {project}")]
    roles = _sa_roles(inv)
    bad = [f"{e} ({', '.join(sorted(roles[e]))})" for e in disabled if e in roles]
    if bad:
        return [("FAIL", resource,
                 f"disabled service accounts still bound: {'; '.join(bad)} | project {project}")]
    return [("PASS", resource,
             f"{len(disabled)} disabled service account(s), none still bound | project {project}")]


def _sa_without_role(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    enabled = sorted(str(G.prop(r, "email") or "").lower()
                     for r in inv.get("service_accounts", []) if not G.prop(r, "disabled"))
    enabled = [e for e in enabled if e]
    if not enabled:
        return [("PASS", resource, f"no enabled service account | project {project}")]
    if not _project_iam_stated(project, inv):
        return [("WARN", resource,
                 f"{len(enabled)} enabled service account(s) but the project's IAM policy is "
                 f"not stated | project {project}")]
    bound = _bound_sa_emails(inv)
    orphans = [e for e in enabled if e not in bound]
    if orphans:
        return [("FAIL", resource,
                 f"enabled service accounts with no hierarchy-level role (resource-level grants "
                 f"not examined): {', '.join(orphans)} | project {project}")]
    return [("PASS", resource,
             f"every enabled service account holds a role on the hierarchy | project {project}")]


def _sa_by_unique_id(inv) -> Dict[str, str]:
    """uniqueId -> email over the account listing (both declared on iam.v1 ServiceAccount)."""
    out: Dict[str, str] = {}
    for r in inv.get("service_accounts", []):
        uid, email = str(G.prop(r, "uniqueId") or ""), str(G.prop(r, "email") or "").lower()
        if uid and email:
            out[uid] = email
    return out


def _key_sa_email(rec: AssetRecord, by_uid: Optional[Dict[str, str]] = None) -> str:
    """The service account a key belongs to, from the asset name
    ``.../serviceAccounts/<account>/keys/<id>`` (or the resource's own name). Cloud Asset
    Inventory names a key's account by its UNIQUE ID, so an id is resolved to its email
    through the listing (R-11); an id the listing does not carry is returned as the id."""
    by_uid = by_uid or {}
    seen = ""
    for src in (rec.id, str(G.prop(rec, "name") or "")):
        if "/serviceAccounts/" in src and "/keys/" in src:
            acct = src.split("/serviceAccounts/", 1)[1].split("/keys/", 1)[0].lower()
            if "@" in acct:
                return acct
            if acct in by_uid:
                return by_uid[acct]
            seen = seen or acct
    return seen


def _active_user_keys(inv) -> Dict[str, List[str]]:
    """account -> its active user-managed keys; the account is an email, or a unique id
    the listing could not resolve (``"@" not in`` it)."""
    by_uid = _sa_by_unique_id(inv)
    out: Dict[str, List[str]] = {}
    for r in inv.get("service_account_keys", []):
        if str(G.prop(r, "keyType") or "") != "USER_MANAGED" or G.prop(r, "disabled"):
            continue
        email = _key_sa_email(r, by_uid)
        if email:
            out.setdefault(email, []).append(r.name)
    return out


def _privileged_sa_with_key(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    keys = _active_user_keys(inv)
    if not keys:
        return [("PASS", resource, f"no active user-managed key | project {project}")]
    if not _project_iam_stated(project, inv):
        return [("WARN", resource,
                 f"user-managed keys exist for {len(keys)} account(s) but the project's IAM "
                 f"policy is not stated | project {project}")]
    roles = _sa_roles(inv)
    bad, unresolved = [], []
    for email, ids in sorted(keys.items()):
        if "@" not in email:
            unresolved.append(email)
            continue
        admin = sorted(r for r in roles.get(email, ()) if G.is_admin_role(r))
        if admin:
            bad.append(f"{email} holds {', '.join(admin)} and has {len(ids)} active user-managed key(s)")
    if bad:
        return [("FAIL", resource, f"privileged service accounts with keys: {'; '.join(bad)} | "
                                   f"project {project}")]
    if unresolved:
        return [("WARN", resource,
                 f"active user-managed keys on account(s) named by a unique id no listed service "
                 f"account carries ({', '.join(unresolved)}); whether they hold an administrative "
                 f"role is not established | project {project}")]
    return [("PASS", resource,
             f"no service account with a user-managed key holds an administrative role | "
             f"project {project}")]


def _multiple_user_keys(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    keys = _active_user_keys(inv)
    bad = [f"{email} ({len(ids)} keys)" for email, ids in sorted(keys.items()) if len(ids) > 1]
    if bad:
        return [("FAIL", resource,
                 f"service accounts with more than one active user-managed key: {', '.join(bad)} | "
                 f"project {project}")]
    return [("PASS", resource,
             f"no service account has more than one active user-managed key | project {project}")]


CHECKS = {
    "GCP-IAM-01": ("resource_manager_iam", _public_binding),
    "GCP-IAM-02": ("resource_manager_iam", _sa_admin),
    "GCP-IAM-03": ("resource_manager_iam", _sa_user_at_node),
    "GCP-IAM-04": ("resource_manager_iam", _consumer_accounts),
    "GCP-IAM-05": ("resource_manager_iam", _sa_sod),
    "GCP-IAM-06": ("resource_manager_iam", _kms_sod),
    "GCP-IAM-07": ("service_account_keys", _user_managed_key),
    "GCP-IAM-08": ("service_account_keys", _make_key_age(_collected_at)),
    "GCP-IAM-09": ("service_account_iam", _public_binding),
    "GCP-IAM-10": ("custom_roles", _custom_role_escalates),
    "GCP-IAM-11": ("api_keys", _api_key_exists),
    "GCP-IAM-12": ("api_keys", _api_key_restricted),
    "GCP-IAM-13": ("api_keys", _make_api_key_age(_collected_at)),
    "GCP-IAM-15": ("resource_manager_iam", _editor_to_humans),
    "GCP-IAM-16": ("resource_manager_iam", _basic_role_at_root),
    "GCP-IAM-17": ("resource_manager_iam", _too_many_owners),
    "GCP-IAM-18": ("resource_manager_iam", _deleted_members),
    "GCP-IAM-19": ("resource_manager_iam", _domain_members),
    "GCP-IAM-20": ("resource_manager_iam", _make_expired_conditions(_collected_at)),
    "GCP-IAM-23": ("resource_manager_iam", _iam_write_to_humans),
    "GCP-IAM-24": ("resource_manager_iam", _make_cross_project_sa(_project_ids)),
    "GCP-IAM-25": ("service_account_iam", _sa_own_policy_basic_role),
    "GCP-IAM-26": ("service_accounts", _default_sa_enabled),
    "GCP-IAM-29": ("api_keys", _api_key_bound_to_sa),
    "GCP-IAM-31": ("essential_contacts", _consumer_contact),
    "GCP-IAM-32": ("essential_contacts", _contact_validation),
    "GCP-IAM-33": ("custom_roles", _custom_role_resource_setiam),
    "GCP-IAM-34": ("resource_manager_iam", _service_admin_at_root),
    "GCP-IAM-35": ("resource_manager_iam", _sa_credential_roles_at_node),
    "GCP-IAM-36": ("resource_manager_iam", _privileged_direct_to_user),
}
PROJECT_CHECKS = {
    "GCP-IAM-14": (("essential_contacts",), _security_contact),
    "GCP-IAM-21": (("service_accounts", "resource_manager_iam"), _disabled_sa_bound),
    "GCP-IAM-22": (("service_accounts", "resource_manager_iam"), _sa_without_role),
    # the account listing joins a key, named by unique id, to the email its roles are bound to
    "GCP-IAM-27": (("service_account_keys", "resource_manager_iam", "service_accounts"),
                   _privileged_sa_with_key),
    "GCP-IAM-28": (("service_account_keys",), _multiple_user_keys),
    "GCP-IAM-30": (("essential_contacts",), _other_contacts),
}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
