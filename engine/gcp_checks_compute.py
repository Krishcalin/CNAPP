"""GCP Compute Engine checks: the identity a VM runs as, the metadata settings that open
or close it, the protections on its disks and boot chain, and the same questions asked of
the instance templates that keep recreating the fleet.

Read from Cloud Asset Inventory: ``instances``, ``instance_templates``, ``compute_projects``
(project-wide metadata), ``disks``, ``snapshots``, ``images`` and ``image_iam``. A VM setting
that can be set at the project and overridden on the instance (OS Login, project SSH keys)
is judged on the instance with the project as the inherited layer; the instance record alone
cannot say what the project says, so the project-wide check is separate. Every instance
check that a template can pre-decide (public address, Shielded VM, IP forwarding, serial
console, SSH keys, metadata secrets, the default network) has a template twin, because a
fix on a running instance lasts until the managed instance group recreates it.
"""
from __future__ import annotations

import re
from typing import Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-COMPUTE"

_D = [
    G.define("GCP-VM-01", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud compute instances set-service-account <VM> --zone=<ZONE> "
             "--service-account=<DEDICATED_SA> --scopes=<SCOPES>",
             "The instance runs as the Compute Engine default service account. Google binds "
             "that account to roles/editor on the project unless an organization policy "
             "stops it. So any code on the VM can read a token that edits every resource in "
             "the project. An attacker who reaches the VM's metadata server through an SSRF, "
             "a web shell or a stolen session can read it too. Google's threat reports name "
             "the over-privileged default service account on a reachable VM as the most "
             "common way to go from one compromised host to the whole project.",
             "If the VM is compromised, the project is compromised.",
             ("Create a dedicated service account for the workload with only the roles it "
              "needs: gcloud iam service-accounts create <NAME>.",
              "Stop the VM and switch it: gcloud compute instances set-service-account <VM> "
              "--zone=<ZONE> --service-account=<DEDICATED_SA> --scopes=cloud-platform.",
              "Enforce iam.automaticIamGrantsForDefaultServiceAccounts so the default account "
              "stops receiving editor on new projects."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-02", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud compute instances set-service-account <VM> --zone=<ZONE> "
             "--scopes=logging-write,monitoring-write",
             "The instance runs as the Compute Engine default service account with the "
             "cloud-platform access scope (or every scope). Access scopes are the older "
             "limit on what a VM's token may call. The cloud-platform scope removes that "
             "limit completely, so the token can call every API the account's IAM roles "
             "allow. Google binds the default account to roles/editor on the project unless "
             "an organization policy stops it. So a read of the metadata server on this VM "
             "gives a token that can change almost everything in the project. Another "
             "service account with the same scope is reported by GCP-VM-39.",
             "The VM's token can reach every API the default service account is allowed to "
             "call.",
             ("Move the workload to a dedicated service account with only the roles it "
              "needs (GCP-VM-01).",
              "Set the narrow scopes: gcloud compute instances set-service-account <VM> "
              "--zone=<ZONE> --scopes=logging-write,monitoring-write,<others>.",
              "Enforce iam.automaticIamGrantsForDefaultServiceAccounts so the default account "
              "stops receiving editor on new projects."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-03", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute instances add-metadata <VM> --zone=<ZONE> "
             "--metadata=block-project-ssh-keys=TRUE",
             "The instance accepts project-wide SSH keys (block-project-ssh-keys is not TRUE "
             "and OS Login is off). Any key added to the project's common metadata then logs "
             "in to this VM as the user it names. So the project-level permission "
             "compute.projects.setCommonInstanceMetadata gives root on every VM, and a key "
             "added for one machine years ago still opens all of them. Blocking project "
             "keys, or better, enabling OS Login, keeps SSH access separate for each machine "
             "and tied to an identity.",
             "Anyone who can edit project metadata can log in to the VM.",
             ("Prefer OS Login (GCP-VM-04), which replaces metadata keys completely.",
              "Otherwise block project keys on the instance: gcloud compute instances "
              "add-metadata <VM> --zone=<ZONE> --metadata=block-project-ssh-keys=TRUE.",
              "Remove keys that are no longer needed from the project's common instance "
              "metadata."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-04", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute project-info add-metadata --metadata=enable-oslogin=TRUE",
             "OS Login is not enabled for the project's instances (the project metadata does "
             "not set enable-oslogin=TRUE). Without OS Login, Linux access uses SSH keys "
             "stored in metadata. These keys have no owner identity and no MFA. They are not "
             "revoked when the person's Google account is disabled, and they are copied "
             "freely. OS Login ties SSH to the Cloud Identity account and enforces 2-step "
             "verification where configured. Access ends as soon as the account ends.",
             "SSH access uses keys with no owner and no expiry, outside identity lifecycle control.",
             ("Enable it project-wide: gcloud compute project-info add-metadata "
              "--metadata=enable-oslogin=TRUE.",
              "Grant roles/compute.osLogin or osAdminLogin to the people who need shell "
              "access, and remove metadata SSH keys.",
              "Enforce the organization policy compute.requireOsLogin so no instance can "
              "override it."),
             "compute_projects", "read Compute Engine project settings"),
    G.define("GCP-VM-05", SECTION, "MEDIUM", G.CONFIG,
             "gcloud compute instances add-metadata <VM> --zone=<ZONE> "
             "--metadata=serial-port-enable=FALSE",
             "Interactive serial console access is enabled on the instance. The serial "
             "console can be reached over the internet from Google's gateway. It does not "
             "pass through VPC firewalls or the instance's network at all, and it "
             "authenticates with SSH keys in metadata. On a VM that is otherwise private, it "
             "is a login path that avoids every network control the project has, and it is "
             "rarely monitored.",
             "A console login path exists that no firewall rule controls.",
             ("Disable it: gcloud compute instances add-metadata <VM> --zone=<ZONE> "
              "--metadata=serial-port-enable=FALSE.",
              "Enforce the organization policy compute.disableSerialPortAccess.",
              "Use the serial port output log (read-only) for troubleshooting instead."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-06", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute instances create <VM> --can-ip-forward=false",
             "IP forwarding is enabled on the instance, so it may send and receive packets "
             "with source or destination addresses that are not its own. Only a router, NAT "
             "or firewall appliance needs that. On an ordinary VM, it lets a compromised "
             "host spoof traffic, move into subnets that its firewall rules were never "
             "evaluated against, and defeat source-based rules elsewhere in the VPC.",
             "The VM can spoof and route traffic across the VPC.",
             ("Confirm the instance is not meant to be a network appliance.",
              "IP forwarding cannot be changed on a running instance. Recreate it with "
              "--can-ip-forward=false (gcloud compute instances create ...).",
              "Enforce the organization policy compute.restrictProtocolForwardingCreationForTypes "
              "where protocol forwarding is also unwanted."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-07", SECTION, "LOW", G.INTEGRITY,
             "gcloud compute instances update <VM> --zone=<ZONE> --shielded-secure-boot "
             "--shielded-vtpm --shielded-integrity-monitoring",
             "The instance is not a Shielded VM with Secure Boot, vTPM and integrity "
             "monitoring on. Without them, a rootkit or a modified boot loader on the disk "
             "runs on the next boot with nothing to stop it, and nothing in the platform "
             "notices. With them, the firmware refuses unsigned boot components, and the "
             "vTPM measurements let Cloud Monitoring flag a boot that differs from the "
             "known-good baseline. It is the one in-guest integrity control available "
             "without an agent.",
             "A boot-level compromise of the VM is not detected.",
             ("Check the image supports Shielded VM (most Google-provided images do).",
              "Stop the VM and enable the options: gcloud compute instances update <VM> "
              "--zone=<ZONE> --shielded-secure-boot --shielded-vtpm "
              "--shielded-integrity-monitoring.",
              "Enforce compute.requireShieldedVm for new instances."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-08", SECTION, "HIGH", G.BOUNDARY,
             "gcloud compute instances delete-access-config <VM> --zone=<ZONE> "
             "--access-config-name='external-nat'",
             "The instance has a public IP address (an access config on a network "
             "interface). Every port a firewall rule opens can then be reached from the "
             "internet. A VM with a public address is the entry point of the standard GCP "
             "attack path: internet, open port, service vulnerability or weak password, "
             "metadata server, service account token, project. Google's threat reports say "
             "weak or missing credentials on exposed services are the leading initial-access "
             "vector every year. A public IP is what makes that service exposed.",
             "The VM is directly reachable from the internet on every open port.",
             ("Remove the external address: gcloud compute instances delete-access-config "
              "<VM> --zone=<ZONE> --access-config-name='external-nat'.",
              "Reach the VM through IAP TCP forwarding, a bastion or Cloud NAT for egress.",
              "Enforce the organization policy compute.vmExternalIpAccess to deny public "
              "addresses except on the instances listed."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-09", SECTION, "LOW", G.AT_REST,
             "gcloud compute disks create <DISK> --kms-key=<KMS_KEY>",
             "The persistent disk is encrypted with a Google-managed key only, not a "
             "customer-managed (CMEK) or customer-supplied (CSEK) key. Google encrypts every "
             "disk at rest, so this finding is about control of the key, not about "
             "unencrypted data. With a CMEK the organization can disable the key to make "
             "every snapshot and image of the disk unreadable, audit each use of the key, "
             "and meet regulations that require customer-held keys for the data on the disk.",
             "The organization cannot revoke or audit the key protecting the disk.",
             ("Create a key in the disk's region and grant the Compute Engine service agent "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter on it.",
              "Snapshot the disk and recreate it under the key: gcloud compute disks create "
              "<DISK> --source-snapshot=<SNAP> --kms-key=<KMS_KEY>.",
              "Set the project's default disk encryption key so new disks inherit it."),
             "disks", "list persistent disks"),
    G.define("GCP-VM-10", SECTION, "LOW", G.AT_REST,
             "gcloud compute instances create <VM> --confidential-compute --maintenance-policy=TERMINATE",
             "The instance does not use Confidential Computing, so the host can read its "
             "memory. For most workloads that is accepted. For workloads that process "
             "regulated data or keys, a Confidential VM encrypts memory with a key the "
             "hypervisor does not hold. Then a compromised host, a malicious insider at the "
             "provider, or a side channel that dumps memory does not get the data. This "
             "check makes the choice visible for the machine types that support it.",
             "Data in the VM's memory is readable by the host.",
             ("Confirm the workload's machine type supports Confidential VM (N2D, C2D, C3D...).",
              "Recreate the instance with --confidential-compute (it cannot be enabled in place).",
              "Apply this only to the workloads whose data classification requires it."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-11", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud compute instance-templates create <TEMPLATE> --service-account=<DEDICATED_SA> "
             "--scopes=<SCOPES>",
             "The instance template runs its VMs as the Compute Engine default service "
             "account, or with the cloud-platform scope on it. Every instance group that "
             "uses the template gets the same problem, and autoscaling repeats it on every "
             "new VM. A fix applied to one running instance is undone by the next scale-out. "
             "The finding on instances (GCP-VM-01) stays fixed only when it is fixed in the "
             "template.",
             "Every VM the template creates runs with project-editor-level access.",
             ("Create a new template version with a dedicated service account and narrow "
              "scopes: gcloud compute instance-templates create ...",
              "Roll the managed instance group to the new template: gcloud compute "
              "instance-groups managed rolling-action start-update <MIG> --version=template=<TEMPLATE>.",
              "Delete the old template once no group references it."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-12", SECTION, "LOW", G.AT_REST,
             "gcloud compute snapshots create <SNAP> --source-disk=<DISK> --kms-key=<KMS_KEY>",
             "The disk snapshot is encrypted with a Google-managed key only. A snapshot is "
             "a complete copy of the disk that remains after the VM is gone. It can be "
             "shared to another project with one IAM binding, and it is the standard way to "
             "exfiltrate (copy out) a whole disk. With a customer-managed key, a snapshot "
             "copied elsewhere is unreadable without the key, and disabling the key revokes "
             "every copy at once.",
             "A copied snapshot is readable without any key the organization controls.",
             ("Set a CMEK on the source disk (GCP-VM-09) so new snapshots inherit it.",
              "Recreate long-lived snapshots under the key: gcloud compute snapshots create "
              "<SNAP> --source-disk=<DISK> --kms-key=<KMS_KEY>.",
              "Delete snapshots that are no longer needed for recovery."),
             "snapshots", "list disk snapshots"),
    # ── instances, continued ────────────────────────────────────────────────
    G.define("GCP-VM-13", SECTION, "LOW", G.RECOVERY,
             "gcloud compute instances update <VM> --zone=<ZONE> --deletion-protection",
             "Deletion protection is off on the instance. Any principal with "
             "compute.instances.delete can delete the VM in one call that cannot be undone. "
             "That permission is in roles/editor and in every compute admin role. The call "
             "also deletes every disk marked auto-delete. Attackers use mass deletion as the "
             "impact stage of an intrusion, and as pressure in a ransom demand. An "
             "automation bug does the same by accident. With deletion protection, that call "
             "returns an error until a second, deliberate change removes the protection.",
             "The VM and its auto-delete disks can be destroyed by a single API call.",
             ("Enable it on long-lived instances: gcloud compute instances update <VM> "
              "--zone=<ZONE> --deletion-protection.",
              "Set it in the instance template or Terraform module so recreated instances keep "
              "it.",
              "Disable boot-disk auto-delete (GCP-VM-19) so the data is kept even after a "
              "deliberate delete."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-14", SECTION, "LOW", G.RECOVERY,
             "gcloud compute instances create <VM> --provisioning-model=STANDARD",
             "The instance is preemptible or a Spot VM. Compute Engine takes it back with 30 "
             "seconds' notice whenever capacity is needed, and a preemptible VM is stopped "
             "after 24 hours in any case. For a batch worker that is intended. For anything "
             "that serves traffic, holds state or runs a security control (a bastion, a "
             "proxy, a log forwarder, a NAT appliance) it is an availability gap that an "
             "attacker does not even have to create. The control simply disappears, and so "
             "does any local evidence on the VM. This check makes the choice visible.",
             "By design, the VM and any control or evidence on it can disappear at any time.",
             ("Confirm the workload tolerates preemption (stateless, retried, no security role).",
              "Otherwise recreate it as a standard VM: gcloud compute instances create <VM> "
              "--provisioning-model=STANDARD (provisioning cannot be changed in place).",
              "Label preemptible fleets so this finding can be waived for them deliberately."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-15", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute instances remove-metadata <VM> --zone=<ZONE> --keys=enable-oslogin",
             "The instance's own metadata sets enable-oslogin to FALSE, which overrides the "
             "project-wide OS Login setting (GCP-VM-04). On this one VM, SSH access again uses "
             "keys in metadata: no identity, no 2-step verification, no revocation when the "
             "person's account is disabled. An attacker who can write instance metadata uses "
             "exactly this override to add a key that lasts longer than the compromised "
             "account. A project-level audit that reads only the project setting never sees it.",
             "SSH to this instance bypasses the identity controls the project enforces.",
             ("Remove the override: gcloud compute instances remove-metadata <VM> --zone=<ZONE> "
              "--keys=enable-oslogin (the project setting then applies).",
              "Remove any ssh-keys entries from the instance metadata and review who added "
              "them (Admin Activity log, setMetadata).",
              "Enforce the organization policy compute.requireOsLogin so the override is "
              "refused."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-16", SECTION, "LOW", G.CONFIG,
             "gcloud compute instances remove-metadata <VM> --zone=<ZONE> "
             "--keys=enable-guest-attributes",
             "Guest attributes are enabled on the instance (enable-guest-attributes=TRUE). Any "
             "process on the VM can publish key-value pairs. Anyone with "
             "compute.instances.getGuestAttributes can then read them through the Compute "
             "Engine API, and agents routinely publish host keys, inventory and status there. "
             "That is an unaudited channel out of the guest and into the control plane. The "
             "organization policy compute.disableGuestAttributesAccess exists because the "
             "feature is rarely needed outside OS Login and specific agents.",
             "In-guest data is published to the API where anyone with instance read access can read it.",
             ("Remove the setting where no agent depends on it: gcloud compute instances "
              "remove-metadata <VM> --zone=<ZONE> --keys=enable-guest-attributes.",
              "Enforce compute.disableGuestAttributesAccess at the organization or folder.",
              "Review what is currently published: gcloud compute instances "
              "get-guest-attributes <VM> --zone=<ZONE>."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-17", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud compute instances update <VM> --zone=<ZONE> --no-enable-nested-virtualization",
             "Nested virtualization is enabled on the instance. Guest VMs started inside it run "
             "outside everything the platform sees: Shielded VM measurements, OS Login, the "
             "OS Config agent, VPC Flow Logs at the inner layer, and the asset inventory this "
             "scan reads. A compromised host can run a hidden workload, such as a cryptominer "
             "or a staging machine, as a nested VM, and nothing in GCP records it. The organization "
             "policy compute.disableNestedVirtualization exists for estates that do not need "
             "it.",
             "Workloads can run on the VM that no platform control or inventory observes.",
             ("Confirm nested virtualization is required (CI emulators, nested hypervisor labs).",
              "Otherwise stop the VM and disable it: gcloud compute instances update <VM> "
              "--zone=<ZONE> --no-enable-nested-virtualization.",
              "Enforce compute.disableNestedVirtualization where it is never needed."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-18", SECTION, "LOW", G.INVENTORY,
             "gcloud compute instances add-labels <VM> --zone=<ZONE> --labels=owner=<TEAM>,env=<ENV>",
             "The instance has no labels. Labels are how an owner, an environment and a "
             "data classification stay with the resource. Attribution (which team is paged "
             "for this finding), scoping (which VMs may have a public address) and cost "
             "control all read them. When an unlabelled VM is found exposed, nobody owns it, "
             "so it stays exposed. Forgotten, unlabelled VMs are the typical host of a "
             "cryptominer discovered months later.",
             "Findings on the VM cannot be sent to an owner, and its exposure cannot be scoped.",
             ("Label it: gcloud compute instances add-labels <VM> --zone=<ZONE> "
              "--labels=owner=<TEAM>,env=<ENV>.",
              "Set labels in the instance template or IaC so new instances inherit them.",
              "Treat an unlabelled production VM as unowned and decide whether it should exist."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-19", SECTION, "LOW", G.RECOVERY,
             "gcloud compute instances set-disk-auto-delete <VM> --zone=<ZONE> "
             "--disk=<DISK> --no-auto-delete",
             "The instance's boot disk is set to auto-delete with the instance. The VM may "
             "be deleted by an attacker hiding their actions, by an autoscaler or by a "
             "mistaken script. The same call then removes the disk and everything on it "
             "(logs, the evidence of what ran, the data the application wrote locally), with "
             "no recovery. Keeping the disk makes deletion reversible and keeps the forensic "
             "evidence an investigation needs. Snapshots (GCP-VM-36) cover the disks that "
             "must be deleted.",
             "Deleting the VM destroys its disk and the evidence on it in one step.",
             ("Turn off auto-delete for the boot disk: gcloud compute instances "
              "set-disk-auto-delete <VM> --zone=<ZONE> --disk=<DISK> --no-auto-delete.",
              "For stateless fleets behind a managed instance group, keep auto-delete and rely "
              "on central logging instead. Record the decision.",
              "Enable deletion protection (GCP-VM-13) on the long-lived instances."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-20", SECTION, "MEDIUM", G.PATCHING,
             "gcloud compute images describe <IMAGE> --format='value(deprecated.state)'",
             "A persistent disk was built from a custom image of this project that is now "
             "DEPRECATED, OBSOLETE or DELETED. An image is deprecated because a newer build "
             "replaced it, usually with security patches. So every disk that still runs the "
             "old image has the vulnerabilities the new image fixed, and nothing in the "
             "running VM reports it. Deprecation is the image owner's own statement that "
             "the build should no longer be used. This check shows the instances that still "
             "use it.",
             "VMs run a build that its image owner has withdrawn, with the flaws the new image fixed.",
             ("Find the current image in the family: gcloud compute images describe-from-family "
              "<FAMILY>, and rebuild or roll the instances onto it.",
              "For managed instance groups, update the template and start a rolling update.",
              "Set deprecated.replacement on old images so people can find the fix: gcloud "
              "compute images deprecate <IMAGE> --state=DEPRECATED --replacement=<NEW>."),
             "disks", "list persistent disks"),
    G.define("GCP-VM-21", SECTION, "HIGH", G.SHARED_CRED,
             "gcloud compute instances remove-metadata <VM> --zone=<ZONE> --keys=<KEY>",
             "The instance's metadata carries a value that looks like a secret: a private key "
             "block, a Google API key or OAuth token, an AWS access key, a service-account JSON "
             "key, or a password/token assignment inside a startup script. Every process on the "
             "VM can read instance metadata through the metadata server with no credential at "
             "all (an SSRF is enough). Anyone with compute.instances.get can read it too, and "
             "it is copied into Cloud Logging and the asset inventory. A secret placed there is "
             "published to everyone who can see the VM.",
             "Credentials in metadata are readable by any process on the VM and any instance viewer.",
             ("Remove the value: gcloud compute instances remove-metadata <VM> --zone=<ZONE> "
              "--keys=<KEY>, and rotate the credential it contained.",
              "Move secrets to Secret Manager and have the startup script fetch them with the "
              "VM's service account.",
              "Search the Admin Activity log for who set the metadata and when it was readable."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-22", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud compute instances network-interfaces update <VM> --zone=<ZONE> "
             "--network=<NETWORK> --subnetwork=<SUBNET>",
             "The instance is attached to the default VPC network. The default network comes "
             "with the default-allow-* firewall rules (SSH, RDP and ICMP from the whole "
             "internet, every protocol between instances) and auto-mode subnets in every "
             "region. So a VM placed there can be reached from the internet on its "
             "administrative ports as soon as it has a public address. Once compromised, it "
             "reaches every other default-network VM on every port. GCP-NET-01 reports the "
             "network. This check reports the workloads that are in it.",
             "The VM gets SSH/RDP rules open to the internet and a network with no separation "
             "between instances.",
             ("Create a custom-mode network with per-tier subnets and firewall rules "
              "(GCP-NET-02).",
              "Move the instance: gcloud compute instances network-interfaces update <VM> "
              "--zone=<ZONE> --network=<NETWORK> --subnetwork=<SUBNET> (stopped instances), "
              "or recreate it from its disk.",
              "Delete the default network once empty (GCP-NET-01)."),
             "instances", "list Compute Engine instances"),
    G.define("GCP-VM-23", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute instances remove-metadata <VM> --zone=<ZONE> --keys=ssh-keys",
             "SSH public keys are stored in the instance's metadata (ssh-keys) and OS Login is "
             "not enabled on it, so those keys log in. A metadata key has no owner identity, no "
             "expiry and no 2-step verification, and it is not revoked when the person leaves. "
             "It is also the persistence technique attackers use after a compromise (Stratus "
             "Red Team: register an SSH key in instance metadata), because a key added once "
             "stays valid for the life of the VM. Under OS Login the same field is ignored.",
             "SSH access to the VM with no owner and no expiry, outside identity lifecycle control.",
             ("Enable OS Login on the project (GCP-VM-04) and remove the keys: gcloud compute "
              "instances remove-metadata <VM> --zone=<ZONE> --keys=ssh-keys.",
              "Compare the keys against known administrators. An unknown key is an indicator "
              "of compromise.",
              "Grant roles/compute.osLogin to the people who need shell access instead."),
             "instances", "list Compute Engine instances"),
    # ── project-wide settings, continued ────────────────────────────────────
    G.define("GCP-VM-24", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute project-info remove-metadata --keys=ssh-keys",
             "The project's common instance metadata carries SSH public keys (ssh-keys) and OS "
             "Login is not enabled, so every key listed logs in to every Linux instance in the "
             "project that does not block project keys (GCP-VM-03). One project-level key gives "
             "root on the whole fleet. It has no owner identity or expiry, and the permission "
             "to add one (compute.projects.setCommonInstanceMetadata) is held by roles/editor. "
             "Attackers add a project key for persistence because it remains after any single "
             "VM is rebuilt.",
             "Every instance in the project accepts the same SSH keys, with no owner and no expiry.",
             ("Enable OS Login project-wide (GCP-VM-04) and remove the keys: gcloud compute "
              "project-info remove-metadata --keys=ssh-keys.",
              "Compare the key list against known administrators and treat unknown keys as "
              "indicators of compromise.",
              "Review who modified project metadata in the Admin Activity log."),
             "compute_projects", "read Compute Engine project settings"),
    G.define("GCP-VM-25", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute project-info add-metadata --metadata=enable-oslogin-2fa=TRUE",
             "OS Login 2-step verification is not enabled for the project (enable-oslogin-2fa "
             "is not TRUE), or OS Login itself is off so it cannot apply. With OS Login alone, "
             "a stolen Google account that holds roles/compute.osLogin gives a shell on every VM "
             "in the project. With 2FA the SSH session asks for a second factor at login, so a "
             "phished password or a leaked gcloud credential is not enough. It is the one "
             "place in Compute Engine where MFA can be enforced on shell access.",
             "A single stolen credential gives a shell on every instance in the project.",
             ("Enable OS Login first (GCP-VM-04), then 2FA: gcloud compute project-info "
              "add-metadata --metadata=enable-oslogin-2fa=TRUE.",
              "Make sure the administrators have 2-step verification enrolled on their Google "
              "accounts, or the login fails.",
              "Enforce compute.requireOsLogin so no instance can turn it off."),
             "compute_projects", "read Compute Engine project settings"),
    G.define("GCP-VM-26", SECTION, "LOW", G.PATCHING,
             "gcloud compute project-info add-metadata --metadata=enable-osconfig=TRUE",
             "VM Manager (the OS Config agent) is not enabled for the project "
             "(enable-osconfig is not TRUE in the project metadata). VM Manager gives "
             "Google Cloud an inventory of installed packages, available updates and "
             "vulnerability reports for every VM, and it applies patch jobs. Without it, the "
             "platform does not know the patch level of the fleet, and CIS GCP 4.12 (latest OS "
             "updates installed) cannot be assessed. The attacker then finds a known-vulnerable "
             "package on an internet-exposed VM before the operator does.",
             "The platform cannot see the patch state of any VM in the project.",
             ("Enable it project-wide: gcloud compute project-info add-metadata "
              "--metadata=enable-osconfig=TRUE (the agent ships in Google images).",
              "Enable the OS Config API and grant the VM service accounts the OS Config "
              "roles.",
              "Review the vulnerability reports and schedule patch deployments."),
             "compute_projects", "read Compute Engine project settings"),
    # ── instance templates, mirroring the instance checks ───────────────────
    G.define("GCP-VM-27", SECTION, "HIGH", G.BOUNDARY,
             "gcloud compute instance-templates create <TEMPLATE> --no-address",
             "The instance template gives its VMs a public IP address (an access config on a "
             "network interface). Every instance group that uses the template, and every "
             "scale-out, then creates VMs that can be reached from the internet. A public "
             "address removed from one running instance (GCP-VM-08) comes back with the next "
             "instance the group creates. The exposure is decided in the template, and the "
             "finding on instances stays fixed only when it is fixed here.",
             "Every VM the template creates is directly reachable from the internet.",
             ("Create a new template version without an external address: gcloud compute "
              "instance-templates create <TEMPLATE> --no-address.",
              "Give the fleet egress through Cloud NAT and admin access through IAP.",
              "Roll the managed instance group onto the new template and delete the old one."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-28", SECTION, "LOW", G.INTEGRITY,
             "gcloud compute instance-templates create <TEMPLATE> --shielded-secure-boot "
             "--shielded-vtpm --shielded-integrity-monitoring",
             "The instance template does not enable Shielded VM (Secure Boot, vTPM and "
             "integrity monitoring). Every VM the template creates boots without firmware "
             "verification of the boot chain. It also boots without the measurements that "
             "let Cloud Monitoring flag a changed boot loader or kernel. So a rootkit on the "
             "image or on a disk stays unnoticed across the whole fleet, and a fix on one "
             "running instance (GCP-VM-07) is undone by the next scale-out.",
             "A boot-level compromise of any VM the template creates is not detected.",
             ("Create a new template version with the options: gcloud compute "
              "instance-templates create <TEMPLATE> --shielded-secure-boot --shielded-vtpm "
              "--shielded-integrity-monitoring.",
              "Roll the managed instance group onto it.",
              "Enforce compute.requireShieldedVm so a template without them is refused."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-29", SECTION, "MEDIUM", G.NETWORK,
             "gcloud compute instance-templates create <TEMPLATE> --can-ip-forward=false",
             "The instance template enables IP forwarding, so every VM it creates may send and "
             "receive packets with addresses that are not its own. That is required for a "
             "router or firewall appliance. In a template for an ordinary fleet, it lets any "
             "compromised instance spoof traffic, move into subnets whose firewall rules never "
             "considered it, and defeat source-based rules across the VPC. The autoscaler "
             "keeps creating such instances after any single one is fixed.",
             "Every VM the template creates can spoof and route traffic across the VPC.",
             ("Create a new template version with --can-ip-forward=false.",
              "Roll the managed instance group onto it and delete the old template.",
              "If the fleet really is a network appliance, record that and keep its subnet "
              "rules strict."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-30", SECTION, "MEDIUM", G.CONFIG,
             "gcloud compute instance-templates create <TEMPLATE> --metadata=serial-port-enable=FALSE",
             "The instance template enables the interactive serial console "
             "(serial-port-enable=TRUE) for every VM it creates. The serial console is reached "
             "over the internet through Google's gateway. It passes through no VPC firewall and "
             "authenticates with SSH keys in metadata. So a whole fleet gets a login path "
             "that no network control governs and that is rarely monitored. Disabling it on "
             "one instance (GCP-VM-05) lasts only until the group recreates that instance.",
             "Every VM the template creates has a console login path outside the firewall.",
             ("Create a new template version with --metadata=serial-port-enable=FALSE (or "
              "without the key).",
              "Roll the managed instance group onto it.",
              "Enforce compute.disableSerialPortAccess."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-31", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud compute instance-templates create <TEMPLATE> "
             "--metadata=enable-oslogin=TRUE,block-project-ssh-keys=TRUE",
             "The instance template leaves project-wide SSH keys accepted (block-project-ssh-"
             "keys is not TRUE) and does not enable OS Login, or sets enable-oslogin=FALSE and "
             "so overrides the project. Every VM the template creates then accepts the keys in "
             "project metadata. Those keys have no owner and no expiry, and anyone who can "
             "edit project metadata can set them. A fix on a running instance (GCP-VM-03) is "
             "lost on the next scale-out. The fleet's SSH settings are decided in the template.",
             "Every VM the template creates accepts project-wide or metadata SSH keys.",
             ("Create a new template version with --metadata=enable-oslogin=TRUE (or at least "
              "block-project-ssh-keys=TRUE).",
              "Roll the managed instance group onto it.",
              "Enforce compute.requireOsLogin so the override is refused."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-32", SECTION, "HIGH", G.SHARED_CRED,
             "gcloud compute instance-templates create <TEMPLATE> --metadata-from-file=startup-script=<FILE>",
             "The instance template's metadata carries a value that looks like a secret (a "
             "private key block, an API key or token, an AWS access key, a service-account JSON "
             "key, a password assignment in a startup script). Every VM the template creates "
             "exposes it through the metadata server to any process on the VM without a "
             "credential. The template itself is readable by anyone with "
             "compute.instanceTemplates.get. On every scale-out the secret is copied into "
             "every instance's metadata, Cloud Logging and the asset inventory.",
             "A credential is copied to every VM the template creates and to every template reader.",
             ("Rotate the credential, then create a new template version whose startup script "
              "fetches it from Secret Manager with the VM's service account.",
              "Roll the managed instance group onto the new template and delete the old one "
              "(a template cannot be edited in place).",
              "Search the Admin Activity log for who read the template while the value was in it."),
             "instance_templates", "list instance templates"),
    G.define("GCP-VM-33", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud compute instance-templates create <TEMPLATE> --network=<NETWORK> --subnet=<SUBNET>",
             "The instance template places its VMs in the default VPC network. So every "
             "instance group that uses it puts its fleet behind the default-allow-* firewall rules "
             "(SSH, RDP, ICMP from the whole internet; every protocol between instances) in "
             "auto-mode subnets in every region. A fleet created from this template can be "
             "reached from the internet on its administrative ports as soon as it has a public "
             "address. Once compromised, it has no network separation from any other "
             "default-network VM.",
             "Every VM the template creates inherits the default network's open rules.",
             ("Create a new template version on a custom-mode network and subnet: gcloud "
              "compute instance-templates create <TEMPLATE> --network=<NETWORK> --subnet=<SUBNET>.",
              "Roll the managed instance group onto it.",
              "Delete the default network once empty (GCP-NET-01)."),
             "instance_templates", "list instance templates"),
    # ── images ──────────────────────────────────────────────────────────────
    G.define("GCP-VM-34", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud compute images remove-iam-policy-binding <IMAGE> --member=allUsers "
             "--role=roles/compute.imageUser",
             "The custom image is shared with allUsers or allAuthenticatedUsers. A Compute "
             "Engine image is a complete copy of a boot disk: the operating system, the "
             "application, its configuration files, and whatever credentials, keys and data "
             "were on the disk when it was captured. Public sharing lets anyone with a Google "
             "account (or anyone at all) create a VM from it in their own project and read every "
             "byte. This is the disk/snapshot exfiltration path in its image form. Google's "
             "own detector (PUBLIC_COMPUTE_IMAGE) flags exactly this binding.",
             "Anyone on the internet can boot the image and read everything that was on the disk.",
             ("Remove the public binding: gcloud compute images remove-iam-policy-binding "
              "<IMAGE> --member=allUsers --role=roles/compute.imageUser (and allAuthenticatedUsers).",
              "Rotate every credential the image may contain and review the image's usage logs.",
              "Share images with specific projects or groups only, and enforce "
              "constraints/compute.storageResourceUseRestrictions."),
             "image_iam", "read IAM policies on images"),
    G.define("GCP-VM-35", SECTION, "LOW", G.AT_REST,
             "gcloud compute images create <IMAGE> --source-disk=<DISK> --kms-key=<KMS_KEY>",
             "The custom image is encrypted with a Google-managed key only. An image is a "
             "complete, portable copy of a disk. It can be shared to another project with one "
             "IAM binding (GCP-VM-34), and it remains after the VM and disk are gone. With a "
             "customer-managed key, a copy created elsewhere is unreadable without the key, each "
             "use is audited, and disabling the key revokes every VM that could be built from "
             "it. It is the same control GCP-VM-09/12 apply to disks and snapshots.",
             "The organization cannot revoke or audit the key protecting a portable copy of the disk.",
             ("Create the image under a key: gcloud compute images create <IMAGE> "
              "--source-disk=<DISK> --kms-key=<KMS_KEY>, and grant the Compute Engine service "
              "agent roles/cloudkms.cryptoKeyEncrypterDecrypter on it.",
              "Deprecate the unencrypted image with a replacement pointer and delete it once "
              "no instance uses it.",
              "Build images under the key in the image pipeline so new ones inherit it."),
             "images", "list images"),
    # ── disks and snapshots, continued ──────────────────────────────────────
    G.define("GCP-VM-36", SECTION, "LOW", G.RECOVERY,
             "gcloud compute disks add-resource-policies <DISK> --zone=<ZONE> "
             "--resource-policies=<SNAPSHOT_SCHEDULE>",
             "The persistent disk has no snapshot schedule (no resource policy attached). "
             "Scheduled snapshots are the only platform-level backup of a disk. Without them "
             "there is nothing to restore from after ransomware encrypts the volume, an "
             "attacker deletes the VM and its disk, or a bad deployment corrupts the data. "
             "The recovery time is then the time needed to rebuild everything from the start. "
             "A schedule with retention also gives an investigation a copy from before the "
             "incident to compare against.",
             "Loss or encryption of the disk cannot be recovered from the platform.",
             ("Create a schedule: gcloud compute resource-policies create snapshot-schedule "
              "<NAME> --region=<REGION> --daily-schedule --start-time=02:00 "
              "--max-retention-days=14.",
              "Attach it: gcloud compute disks add-resource-policies <DISK> --zone=<ZONE> "
              "--resource-policies=<NAME>.",
              "Store snapshots under a CMEK (GCP-VM-12) and test a restore."),
             "disks", "list persistent disks"),
    G.define("GCP-VM-37", SECTION, "LOW", G.INVENTORY,
             "gcloud compute disks delete <DISK> --zone=<ZONE>",
             "The persistent disk is READY and attached to no instance. An orphaned disk still "
             "holds every byte of the data its former VM wrote, such as credentials, databases "
             "and logs. Nothing runs on it to patch, monitor or own it, and anyone with "
             "compute.disks.createSnapshot or the ability to attach it to a VM can read all of "
             "it. Orphaned disks build up from deleted VMs that kept their disks (GCP-VM-19 "
             "asks for exactly that) and are then forgotten. The fix is to snapshot and "
             "delete, not to leave data unattended.",
             "Unowned data at rest that nobody monitors and anyone with disk access can read.",
             ("List orphans: gcloud compute disks list --filter='-users:*'.",
              "Snapshot what must be kept (under a CMEK) and delete the disk: gcloud compute "
              "disks delete <DISK> --zone=<ZONE>.",
              "Label disks with an owner so the next orphan has one."),
             "disks", "list persistent disks"),
    G.define("GCP-VM-38", SECTION, "LOW", G.INVENTORY,
             "gcloud compute snapshots delete <SNAPSHOT>",
             "The disk snapshot is older than 180 days. A snapshot is a full copy of a disk at "
             "a point in time. It keeps every credential and every record that was on the disk "
             "then, long after they were rotated or deleted from the live system. Anyone with "
             "snapshot access can share it to another project or restore it to a VM. "
             "Stale snapshots are data the organization no longer knows it has. Retention "
             "should be a decision (a schedule with a maximum age), not an accident.",
             "Old copies of disk data remain outside any retention decision or monitoring.",
             ("List old snapshots: gcloud compute snapshots list "
              "--filter='creationTimestamp<-P180D'.",
              "Delete those with no recovery purpose: gcloud compute snapshots delete <SNAPSHOT>.",
              "Replace ad-hoc snapshots with a schedule that enforces --max-retention-days "
              "(GCP-VM-36)."),
             "snapshots", "list disk snapshots"),
    # The half of the old GCP-VM-02 that CIS GCP 4.2 does not name: 4.2 is about the
    # Compute Engine default service account, so only GCP-VM-02 cites it and this check
    # cites no CIS recommendation (review 2026-11-22, K-7).
    G.define("GCP-VM-39", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud compute instances set-service-account <VM> --zone=<ZONE> "
             "--scopes=logging-write,monitoring-write",
             "The instance's service account has the cloud-platform access scope (or every "
             "scope), and the account is not the Compute Engine default one. Access scopes "
             "are the older limit on what a VM's token may call. The cloud-platform scope "
             "removes that limit completely, so the token can call every API the service "
             "account's IAM roles allow. On a VM that runs as a privileged account, a read "
             "of the metadata server then gives full control. Scopes do not replace IAM, "
             "but they are the one limit that still holds after a mistaken role grant. The "
             "default account with this scope is reported by GCP-VM-02.",
             "The VM's token can reach every API its service account is allowed to call.",
             ("Decide which APIs the workload calls and check that the account's IAM roles "
              "grant only those.",
              "Set the narrow scopes: gcloud compute instances set-service-account <VM> "
              "--zone=<ZONE> --scopes=logging-write,monitoring-write,<others>.",
              "Where the application needs cloud-platform, make sure the account's IAM roles "
              "are the real limit and are narrow."),
             "instances", "list Compute Engine instances"),
]
DEFS = {d.id: d for d in _D}

#: Days after which a snapshot is reported as stale (GCP-VM-38).
STALE_SNAPSHOT_DAYS = 180

#: What a secret looks like when it lands in instance metadata (GCP-VM-21 / GCP-VM-32).
#: Each pattern names a credential format, not a word; the last is the assignment form a
#: startup script uses. Public SSH keys (ssh-rsa AAAA...) match none of them.
SECRET_PATTERNS = (
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Google OAuth token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}")),
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("service-account JSON key", re.compile(r'"private_key_id"\s*:')),
    ("password/token assignment", re.compile(
        r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret)\s*[=:]\s*"
        r"['\"]?[^\s'\"$<>{}]{8,}")),
)
#: Metadata keys whose value is a public credential by design.
_PUBLIC_METADATA_KEYS = ("ssh-keys", "sshKeys")


def _service_accounts(rec: AssetRecord):
    return G.prop(rec, "serviceAccounts") or []


def _default_sa(rec: AssetRecord) -> Tuple[str, str]:
    sas = _service_accounts(rec)
    if not sas:
        return "PASS", "no service account attached"
    bad = [str(s.get("email")) for s in sas if G.is_default_service_account(str(s.get("email")))]
    if bad:
        return "FAIL", "runs as default service account " + ", ".join(bad)
    return "PASS", "dedicated service account " + ", ".join(str(s.get("email")) for s in sas)


def _full_scope_accounts(rec: AssetRecord):
    """The instance's service accounts that hold the cloud-platform scope, in three
    lists: the Compute Engine default account, any other named account, and how many
    state no email (so which of the two they are is not in the record)."""
    default, other, unnamed = [], [], 0
    for s in _service_accounts(rec):
        if not any(G.is_cloud_platform_scope(str(x)) for x in (s.get("scopes") or [])):
            continue
        email = s.get("email")
        if not isinstance(email, str) or not email:
            unnamed += 1
        elif G.is_compute_default_service_account(email):
            default.append(email)
        else:
            other.append(email)
    return default, other, unnamed


def _default_sa_cloud_platform_scope(rec: AssetRecord) -> Tuple[str, str]:
    """GCP-VM-02, the check that cites CIS GCP 4.2: the Compute Engine default service
    account with the cloud-platform scope. It used to fail on ANY account with the scope
    and cite 4.2 for all of them (review 2026-11-22, K-7); the others are GCP-VM-39's."""
    if not _service_accounts(rec):
        return "PASS", "no service account attached"
    default, _other, unnamed = _full_scope_accounts(rec)
    if default:
        return "FAIL", ("the Compute Engine default service account " + ", ".join(default)
                        + " has the cloud-platform scope")
    if unnamed:
        return "WARN", ("an attached service account has the cloud-platform scope and its "
                        "email is not stated, so whether it is the Compute Engine default "
                        "service account is not established (the scope itself is reported "
                        "by GCP-VM-39)")
    return "PASS", "no Compute Engine default service account with the cloud-platform scope"


def _other_sa_cloud_platform_scope(rec: AssetRecord) -> Tuple[str, str]:
    """GCP-VM-39: the cloud-platform scope on any account that is not the Compute Engine
    default one. An account that states no email is reported here, since the scope is
    there whichever account it is, and GCP-VM-02 says its half is not established."""
    if not _service_accounts(rec):
        return "PASS", "no service account attached"
    _default, other, unnamed = _full_scope_accounts(rec)
    if other or unnamed:
        named = other + (["a service account whose email is not stated"] if unnamed else [])
        return "FAIL", ", ".join(named) + (" has" if len(named) == 1 else " have") \
            + " the cloud-platform scope"
    return "PASS", ("no service account other than the Compute Engine default one has the "
                    "cloud-platform scope")


def _effective(instance_items, project_items, key: str):
    """An instance metadata key, or the project's when the instance does not set it."""
    v = G.metadata_item(instance_items, key)
    return v if v is not None else G.metadata_item(project_items, key)


def _project_ssh_keys_verdict(instance_items, project_items) -> Tuple[str, str]:
    if G.truthy(_effective(instance_items, project_items, "enable-oslogin")):
        return "PASS", "OS Login enabled (instance or project)"
    if G.truthy(_effective(instance_items, project_items, "block-project-ssh-keys")):
        return "PASS", "project SSH keys blocked (instance or project)"
    return "FAIL", "project-wide SSH keys accepted"


def _serial_port_verdict(instance_items, project_items) -> Tuple[str, str]:
    v = _effective(instance_items, project_items, "serial-port-enable")
    if v is None:
        return "PASS", "serial console not enabled"
    return ("FAIL", "serial console enabled") if G.truthy(v) else ("PASS", "serial console disabled")


def _ssh_keys_verdict(instance_items, project_items) -> Tuple[str, str]:
    keys = G.metadata_item(instance_items, "ssh-keys")
    if keys is None:
        keys = G.metadata_item(instance_items, "sshKeys")
    if keys is None:
        return "PASS", "no SSH keys in instance metadata"
    if G.truthy(_effective(instance_items, project_items, "enable-oslogin")):
        return "PASS", "metadata SSH keys present but ignored under OS Login"
    n = len([line for line in keys.splitlines() if line.strip()])
    return "FAIL", f"{n} SSH key(s) in metadata and OS Login not enabled"


def _with_project_metadata(verdict):
    """A project check over instances + the project's Compute Engine settings, so an
    instance that leaves a key unset inherits the project's value, as GCE does."""
    def check(project: str, inv, snap) -> List[Tuple[str, str, str]]:
        projects = inv.get("compute_projects", [])
        project_items = G.prop(projects[0], "commonInstanceMetadata", "items") if projects else None
        rows = []
        for rec in inv.get("instances", []):
            items = G.prop(rec, "metadata", "items")
            status, message = verdict(items, project_items)
            if projects == [] and status == "PASS" and "project" in message:
                status, message = "WARN", message + " (project settings not read)"
            rows.append((status, rec.id, f"{message} | {rec.name}"))
        return rows
    return check


def _oslogin_project(rec: AssetRecord) -> Tuple[str, str]:
    items = G.prop(rec, "commonInstanceMetadata", "items")
    v = G.metadata_item(items, "enable-oslogin")
    if v is None:
        return "FAIL", "enable-oslogin not set in project metadata"
    return ("PASS", "OS Login enabled project-wide") if G.truthy(v) else \
        ("FAIL", f"enable-oslogin={v}")


def _ip_forward(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "canIpForward")
    return G.flag(v is not None, bool(v), fail="IP forwarding enabled", ok="IP forwarding disabled",
                  unstated="canIpForward not stated")


def _shielded(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "shieldedInstanceConfig")
    if cfg is None:
        return "FAIL", "not a Shielded VM"
    missing = [k for k in ("enableSecureBoot", "enableVtpm", "enableIntegrityMonitoring")
               if not cfg.get(k)]
    if missing:
        return "FAIL", "Shielded VM options off: " + ", ".join(missing)
    return "PASS", "Secure Boot, vTPM and integrity monitoring on"


def _public_ip(rec: AssetRecord) -> Tuple[str, str]:
    nics = G.prop(rec, "networkInterfaces")
    if nics is None:
        return "WARN", "networkInterfaces not stated"
    ips = []
    for n in nics:
        for ac in n.get("accessConfigs") or []:
            ips.append(str(ac.get("natIP") or ac.get("name") or "external"))
        for ac in n.get("ipv6AccessConfigs") or []:
            ips.append(str(ac.get("externalIpv6") or "external-ipv6"))
    if ips:
        return "FAIL", "public address: " + ", ".join(ips)
    return "PASS", "no public address"


def _disk_cmek(rec: AssetRecord) -> Tuple[str, str]:
    key = G.prop(rec, "diskEncryptionKey") or {}
    if key.get("kmsKeyName") or key.get("sha256") or key.get("rawKey") or key.get("rsaEncryptedKey"):
        return "PASS", "customer-managed or customer-supplied key"
    return "FAIL", "Google-managed encryption only"


def _confidential(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "confidentialInstanceConfig") or {}
    if cfg.get("enableConfidentialCompute") or cfg.get("confidentialInstanceType"):
        return "PASS", "Confidential VM"
    return "FAIL", "not a Confidential VM"


def _template_sa(rec: AssetRecord) -> Tuple[str, str]:
    props = G.prop(rec, "properties") or {}
    sas = props.get("serviceAccounts") or []
    if not sas:
        return "PASS", "no service account attached"
    problems = []
    for s in sas:
        if G.is_default_service_account(str(s.get("email"))):
            problems.append(f"default service account {s.get('email')}")
        if any(G.is_cloud_platform_scope(str(x)) for x in (s.get("scopes") or [])):
            problems.append(f"cloud-platform scope on {s.get('email')}")
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", "dedicated service account with narrow scopes"


def _snapshot_cmek(rec: AssetRecord) -> Tuple[str, str]:
    key = G.prop(rec, "snapshotEncryptionKey") or {}
    if key.get("kmsKeyName") or key.get("sha256"):
        return "PASS", "customer-managed or customer-supplied key"
    return "FAIL", "Google-managed encryption only"


# ── instances, continued ──────────────────────────────────────────────────────
def _is_gke_node(rec: AssetRecord) -> bool:
    return str(G.prop(rec, "name") or rec.name).startswith("gke-")


def _deletion_protection(rec: AssetRecord) -> Tuple[str, str]:
    if _is_gke_node(rec):
        return "PASS", "GKE node (lifecycle owned by the node pool)"
    v = G.prop(rec, "deletionProtection")
    if v is None:
        return "FAIL", "deletion protection not set"
    return ("PASS", "deletion protection on") if v else ("FAIL", "deletion protection off")


def _preemptible(rec: AssetRecord) -> Tuple[str, str]:
    if _is_gke_node(rec):
        return "PASS", "GKE node (provisioning decided by the node pool)"
    sched = G.prop(rec, "scheduling")
    if sched is None:
        return "WARN", "scheduling not stated"
    if sched.get("preemptible") or str(sched.get("provisioningModel") or "").upper() == "SPOT":
        return "FAIL", f"{str(sched.get('provisioningModel') or 'preemptible').lower()} VM"
    return "PASS", "standard provisioning"


def _oslogin_override(rec: AssetRecord) -> Tuple[str, str]:
    md = G.prop(rec, "metadata")
    if md is None:
        return "WARN", "metadata not stated"
    v = G.metadata_item(md.get("items"), "enable-oslogin")
    if v is None:
        return "PASS", "inherits the project setting (GCP-VM-04)"
    if G.truthy(v):
        return "PASS", "OS Login enabled on the instance"
    return "FAIL", f"enable-oslogin={v} overrides the project"


def _guest_attributes(rec: AssetRecord) -> Tuple[str, str]:
    v = G.metadata_item(G.prop(rec, "metadata", "items"), "enable-guest-attributes")
    if G.truthy(v):
        return "FAIL", "guest attributes enabled"
    return "PASS", "guest attributes not enabled"


def _nested_virt(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "advancedMachineFeatures", "enableNestedVirtualization"):
        return "FAIL", "nested virtualization enabled"
    return "PASS", "nested virtualization not enabled"


def _labels(rec: AssetRecord) -> Tuple[str, str]:
    labels = G.prop(rec, "labels") or {}
    if labels:
        return "PASS", "labels: " + ", ".join(sorted(labels))
    return "FAIL", "no labels"


def _boot_auto_delete(rec: AssetRecord) -> Tuple[str, str]:
    if _is_gke_node(rec):
        return "PASS", "GKE node (stateless by design)"
    disks = G.prop(rec, "disks")
    if disks is None:
        return "WARN", "disks not stated"
    boot = [d for d in disks if d.get("boot")]
    if not boot:
        return "WARN", "no boot disk stated"
    if any(d.get("autoDelete") is None for d in boot):
        return "WARN", "autoDelete not stated on the boot disk"
    if any(d.get("autoDelete") for d in boot):
        return "FAIL", "boot disk auto-deletes with the instance"
    return "PASS", "boot disk kept on instance deletion"


def _secret_in_items(items) -> list:
    hits = []
    for it in items or ():
        key = str(it.get("key") or "")
        if key in _PUBLIC_METADATA_KEYS:
            continue
        value = str(it.get("value") or "")
        for label, pat in SECRET_PATTERNS:
            if pat.search(value):
                hits.append(f"{key}: {label}")
                break
    return hits


def _metadata_secret(rec: AssetRecord) -> Tuple[str, str]:
    md = G.prop(rec, "metadata")
    if md is None:
        return "WARN", "metadata not stated"
    hits = _secret_in_items(md.get("items"))
    if hits:
        return "FAIL", "secret-looking value in metadata: " + "; ".join(hits)
    return "PASS", "no secret-looking metadata value"


def _nics_in_default(nics) -> Tuple[str, str]:
    if nics is None:
        return "WARN", "networkInterfaces not stated"
    for n in nics:
        net = str(n.get("network") or "")
        if net == "default" or net.rstrip("/").endswith("/networks/default"):
            return "FAIL", "attached to the default network"
    return "PASS", "not in the default network"


def _default_network(rec: AssetRecord) -> Tuple[str, str]:
    return _nics_in_default(G.prop(rec, "networkInterfaces"))


def _ssh_keys_in(items) -> Tuple[str, str]:
    oslogin = G.metadata_item(items, "enable-oslogin")
    keys = G.metadata_item(items, "ssh-keys")
    if keys is None:
        keys = G.metadata_item(items, "sshKeys")
    if keys is None:
        return "PASS", "no SSH keys in metadata"
    if G.truthy(oslogin):
        return "PASS", "metadata SSH keys present but ignored under OS Login"
    n = len([line for line in keys.splitlines() if line.strip()])
    return "FAIL", f"{n} SSH key(s) in metadata and OS Login not enabled"


# ── project-wide settings, continued ──────────────────────────────────────────
def _project_items(rec: AssetRecord):
    md = G.prop(rec, "commonInstanceMetadata")
    return None if md is None else (md.get("items") or [])


def _project_ssh_keys_meta(rec: AssetRecord) -> Tuple[str, str]:
    items = _project_items(rec)
    if items is None:
        return "WARN", "commonInstanceMetadata not stated"
    return _ssh_keys_in(items)


def _oslogin_2fa(rec: AssetRecord) -> Tuple[str, str]:
    items = _project_items(rec)
    if items is None:
        return "WARN", "commonInstanceMetadata not stated"
    if not G.truthy(G.metadata_item(items, "enable-oslogin")):
        return "FAIL", "OS Login is off, so 2-step verification cannot apply (GCP-VM-04)"
    v = G.metadata_item(items, "enable-oslogin-2fa")
    if G.truthy(v):
        return "PASS", "OS Login 2-step verification enforced"
    return "FAIL", "enable-oslogin-2fa not TRUE"


def _osconfig(rec: AssetRecord) -> Tuple[str, str]:
    items = _project_items(rec)
    if items is None:
        return "WARN", "commonInstanceMetadata not stated"
    v = G.metadata_item(items, "enable-osconfig")
    if G.truthy(v):
        return "PASS", "VM Manager (OS Config) enabled project-wide"
    return "FAIL", "enable-osconfig not TRUE" + ("" if v is not None else " (not set)")


# ── instance templates, mirroring the instance checks ─────────────────────────
def _template_props(rec: AssetRecord):
    return G.prop(rec, "properties")


def _template_public_ip(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    nics = props.get("networkInterfaces")
    if nics is None:
        return "WARN", "properties.networkInterfaces not stated"
    if any(n.get("accessConfigs") or n.get("ipv6AccessConfigs") for n in nics):
        return "FAIL", "template assigns a public address"
    return "PASS", "no public address in the template"


def _template_shielded(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    cfg = props.get("shieldedInstanceConfig")
    if cfg is None:
        return "FAIL", "template does not enable Shielded VM"
    missing = [k for k in ("enableSecureBoot", "enableVtpm", "enableIntegrityMonitoring")
               if not cfg.get(k)]
    if missing:
        return "FAIL", "Shielded VM options off: " + ", ".join(missing)
    return "PASS", "Secure Boot, vTPM and integrity monitoring on"


def _template_ip_forward(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    v = props.get("canIpForward")
    return G.flag(v is not None, bool(v), fail="template enables IP forwarding",
                  ok="IP forwarding disabled", unstated="properties.canIpForward not stated")


def _template_serial_port(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    v = G.metadata_item((props.get("metadata") or {}).get("items"), "serial-port-enable")
    if G.truthy(v):
        return "FAIL", "template enables the serial console"
    return "PASS", "serial console not enabled"


def _template_ssh_keys(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    items = (props.get("metadata") or {}).get("items")
    oslogin = G.metadata_item(items, "enable-oslogin")
    if oslogin is not None and not G.truthy(oslogin):
        return "FAIL", f"enable-oslogin={oslogin} overrides the project"
    if G.truthy(oslogin):
        return "PASS", "OS Login enabled in the template"
    if G.truthy(G.metadata_item(items, "block-project-ssh-keys")):
        return "PASS", "project SSH keys blocked"
    return "FAIL", "project-wide SSH keys accepted (block-project-ssh-keys not TRUE)"


def _template_secret(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    hits = _secret_in_items((props.get("metadata") or {}).get("items"))
    if hits:
        return "FAIL", "secret-looking value in template metadata: " + "; ".join(hits)
    return "PASS", "no secret-looking metadata value"


def _template_default_network(rec: AssetRecord) -> Tuple[str, str]:
    props = _template_props(rec)
    if props is None:
        return "WARN", "properties not stated"
    return _nics_in_default(props.get("networkInterfaces"))


# ── images ────────────────────────────────────────────────────────────────────
def _public_image(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    pub = G.public_roles(rec.iam)
    if pub:
        return "FAIL", "public bindings: " + ", ".join(f"{m} as {r}" for r, m in pub)
    return "PASS", "no public binding"


def _image_cmek(rec: AssetRecord) -> Tuple[str, str]:
    key = G.prop(rec, "imageEncryptionKey") or {}
    if key.get("kmsKeyName") or key.get("sha256") or key.get("rawKey") or key.get("rsaEncryptedKey"):
        return "PASS", "customer-managed or customer-supplied key"
    return "FAIL", "Google-managed encryption only"


# ── disks and snapshots, continued ────────────────────────────────────────────
_IMAGE_REF = re.compile(r"projects/([^/]+)/global/images/([^/]+)$")
DEPRECATED_STATES = ("DEPRECATED", "OBSOLETE", "DELETED")


def _deprecated_image_project(project: str, inv, snap):
    """Disks built from a custom image of this project that is deprecated. A disk from an
    image outside the project (Google's public images) is out of this check's scope and
    yields no row: its deprecation state is not in the inventory."""
    images = {}
    for img in inv.get("images", []):
        m = _IMAGE_REF.search(img.id.replace("//compute.googleapis.com/", ""))
        if m:
            images[(m.group(1), m.group(2))] = img
    rows = []
    for disk in inv.get("disks", []):
        src = str(G.prop(disk, "sourceImage") or "")
        m = _IMAGE_REF.search(src)
        if not m or (m.group(1), m.group(2)) not in images:
            continue
        img = images[(m.group(1), m.group(2))]
        state = str(G.prop(img, "deprecated", "state") or "")
        name = str(G.prop(disk, "name") or disk.name)
        if state in DEPRECATED_STATES:
            rows.append(("FAIL", disk.id, f"built from {m.group(2)}, which is {state} | {name}"))
        else:
            rows.append(("PASS", disk.id, f"built from current image {m.group(2)} | {name}"))
    return rows


def _snapshot_schedule(rec: AssetRecord) -> Tuple[str, str]:
    policies = G.prop(rec, "resourcePolicies") or []
    if policies:
        return "PASS", f"{len(policies)} resource policy(ies) attached"
    return "FAIL", "no snapshot schedule attached"


def _unattached_disk(rec: AssetRecord) -> Tuple[str, str]:
    status = str(G.prop(rec, "status") or "")
    if not status:
        return "WARN", "status not stated"
    if status != "READY":
        return "PASS", f"disk {status.lower()}"
    users = G.prop(rec, "users") or []
    if users:
        return "PASS", f"attached to {len(users)} instance(s)"
    return "FAIL", "READY and attached to no instance"


def _make_stale_snapshot(collected_at_of):
    def check(rec: AssetRecord) -> Tuple[str, str]:
        age = G.age_days(str(G.prop(rec, "creationTimestamp") or ""), collected_at_of())
        if age is None:
            return "WARN", ("snapshot age cannot be established (creationTimestamp or "
                            "collection time unknown)")
        if age > STALE_SNAPSHOT_DAYS:
            return "FAIL", f"{int(age)} days old"
        return "PASS", f"{int(age)} days old"
    return check


_COLLECTED_AT = {"value": 0.0}


def _collected_at() -> float:
    return _COLLECTED_AT["value"]


def bind(snap) -> None:
    """Called by ``gcp_checks.evaluate`` before the checks run: the collection time the
    age check judges against (0 means unknown, so GCP-VM-38 says so rather than guess)."""
    _COLLECTED_AT["value"] = float(getattr(snap, "collected_at", 0.0) or 0.0)


CHECKS = {
    "GCP-VM-01": ("instances", _default_sa),
    "GCP-VM-02": ("instances", _default_sa_cloud_platform_scope),
    "GCP-VM-04": ("compute_projects", _oslogin_project),
    "GCP-VM-06": ("instances", _ip_forward),
    "GCP-VM-07": ("instances", _shielded),
    "GCP-VM-08": ("instances", _public_ip),
    "GCP-VM-09": ("disks", _disk_cmek),
    "GCP-VM-10": ("instances", _confidential),
    "GCP-VM-11": ("instance_templates", _template_sa),
    "GCP-VM-12": ("snapshots", _snapshot_cmek),
    "GCP-VM-13": ("instances", _deletion_protection),
    "GCP-VM-14": ("instances", _preemptible),
    "GCP-VM-15": ("instances", _oslogin_override),
    "GCP-VM-16": ("instances", _guest_attributes),
    "GCP-VM-17": ("instances", _nested_virt),
    "GCP-VM-18": ("instances", _labels),
    "GCP-VM-19": ("instances", _boot_auto_delete),
    "GCP-VM-21": ("instances", _metadata_secret),
    "GCP-VM-22": ("instances", _default_network),
    "GCP-VM-24": ("compute_projects", _project_ssh_keys_meta),
    "GCP-VM-25": ("compute_projects", _oslogin_2fa),
    "GCP-VM-26": ("compute_projects", _osconfig),
    "GCP-VM-27": ("instance_templates", _template_public_ip),
    "GCP-VM-28": ("instance_templates", _template_shielded),
    "GCP-VM-29": ("instance_templates", _template_ip_forward),
    "GCP-VM-30": ("instance_templates", _template_serial_port),
    "GCP-VM-31": ("instance_templates", _template_ssh_keys),
    "GCP-VM-32": ("instance_templates", _template_secret),
    "GCP-VM-33": ("instance_templates", _template_default_network),
    "GCP-VM-34": ("image_iam", _public_image),
    "GCP-VM-35": ("images", _image_cmek),
    "GCP-VM-36": ("disks", _snapshot_schedule),
    "GCP-VM-37": ("disks", _unattached_disk),
    "GCP-VM-38": ("snapshots", _make_stale_snapshot(_collected_at)),
    "GCP-VM-39": ("instances", _other_sa_cloud_platform_scope),
}
PROJECT_CHECKS = {
    "GCP-VM-03": (("instances", "compute_projects"), _with_project_metadata(_project_ssh_keys_verdict)),
    "GCP-VM-05": (("instances", "compute_projects"), _with_project_metadata(_serial_port_verdict)),
    "GCP-VM-23": (("instances", "compute_projects"), _with_project_metadata(_ssh_keys_verdict)),
    "GCP-VM-20": (("disks", "images"), _deprecated_image_project),
}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
