"""The multi-cloud IaC fixture corpus (P1.3): one BAD and one GOOD configuration per resource
kind and format. A BAD file deploys every misconfiguration its kind's checks look for; the
GOOD file beside it is the nearest configuration that deploys none of them (the same
resource with the settings corrected). ``tests/test_iac_multicloud.py`` holds the two to
exactly the checks each must and must not fire, and requires every declared IaC check to
FAIL somewhere here.
"""
import json

_PIN4 = '''terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}
'''


def _rule(name, prio, port, src="*", proto="Tcp", ports=None):
    dst = (f'  destination_port_ranges = {json.dumps(ports)}\n' if ports
           else f'  destination_port_range = "{port}"\n')
    return (f'  security_rule {{\n    name = "{name}"\n    priority = {prio}\n'
            f'    direction = "Inbound"\n    access = "Allow"\n    protocol = "{proto}"\n'
            f'    source_port_range = "*"\n  {dst}    source_address_prefix = "{src}"\n'
            f'    destination_address_prefix = "*"\n  }}\n')


AZ_TF_BAD = _PIN4 + '''
resource "azurerm_storage_account" "bad" {
  name                             = "acmebad"
  resource_group_name              = "rg"
  location                         = "westeurope"
  account_tier                     = "Standard"
  account_replication_type         = "LRS"
  https_traffic_only_enabled       = false
  min_tls_version                  = "TLS1_0"
  cross_tenant_replication_enabled = true
}
resource "azurerm_network_security_group" "bad" {
  name                = "nsg-bad"
  location            = "westeurope"
  resource_group_name = "rg"
''' + _rule("ssh", 100, 22) + _rule("rdp", 110, 3389) + \
    _rule("udp", 120, "*", src="Internet", proto="Udp") + \
    _rule("web", 130, None, ports=["80", "443"]) + '''}
resource "azurerm_public_ip" "bad" {
  name                = "pip-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  allocation_method   = "Static"
  sku                 = "Basic"
}
resource "azurerm_key_vault" "bad" {
  name                = "kv-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  tenant_id           = "00000000-0000-0000-0000-000000000000"
  sku_name            = "standard"
}
resource "azurerm_linux_web_app" "bad" {
  name                = "app-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  service_plan_id     = "x"
  site_config {}
}
resource "azurerm_container_registry" "bad" {
  name                   = "acrbad"
  location               = "westeurope"
  resource_group_name    = "rg"
  sku                    = "Premium"
  admin_enabled          = true
  anonymous_pull_enabled = true
}
resource "azurerm_kubernetes_cluster" "bad" {
  name                = "aks-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  dns_prefix          = "aks"
}
resource "azurerm_cognitive_account" "bad" {
  name                = "ai-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  kind                = "OpenAI"
  sku_name            = "S0"
}
resource "azurerm_web_application_firewall_policy" "bad" {
  name                = "waf-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  policy_settings {
    request_body_check = false
  }
  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }
}
resource "azurerm_application_gateway" "bad" {
  name                = "agw-bad"
  location            = "westeurope"
  resource_group_name = "rg"
  sku {
    name = "Standard_v2"
    tier = "Standard_v2"
  }
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20150501"
  }
}
'''

AZ_TF_GOOD = _PIN4 + '''
resource "azurerm_storage_account" "good" {
  name                            = "acmegood"
  resource_group_name             = "rg"
  location                        = "westeurope"
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  public_network_access_enabled   = false
  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = 14
    }
    container_delete_retention_policy {
      days = 14
    }
  }
}
resource "azurerm_storage_account_network_rules" "good" {
  storage_account_id = azurerm_storage_account.good.id
  default_action     = "Deny"
}
resource "azurerm_network_security_group" "good" {
  name                = "nsg-good"
  location            = "westeurope"
  resource_group_name = "rg"
''' + _rule("ssh", 100, 22, src="10.0.0.0/8") + _rule("rdp", 110, 3389, src="10.0.0.0/8") + \
    _rule("udp", 120, "*", src="10.0.0.0/8", proto="Udp") + \
    _rule("web", 130, None, src="10.0.0.0/8", ports=["80", "443"]) + '''}
resource "azurerm_public_ip" "good" {
  name                = "pip-good"
  location            = "westeurope"
  resource_group_name = "rg"
  allocation_method   = "Static"
  sku                 = "Standard"
}
resource "azurerm_key_vault" "good" {
  name                          = "kv-good"
  location                      = "westeurope"
  resource_group_name           = "rg"
  tenant_id                     = "00000000-0000-0000-0000-000000000000"
  sku_name                      = "standard"
  purge_protection_enabled      = true
  rbac_authorization_enabled    = true
  public_network_access_enabled = false
  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }
}
resource "azurerm_linux_web_app" "good" {
  name                = "app-good"
  location            = "westeurope"
  resource_group_name = "rg"
  service_plan_id     = "x"
  https_only          = true
  site_config {}
}
resource "azurerm_container_registry" "good" {
  name                = "acrgood"
  location            = "westeurope"
  resource_group_name = "rg"
  sku                 = "Premium"
}
resource "azurerm_kubernetes_cluster" "good" {
  name                   = "aks-good"
  location               = "westeurope"
  resource_group_name    = "rg"
  dns_prefix             = "aks"
  local_account_disabled = true
  api_server_access_profile {
    authorized_ip_ranges = ["203.0.113.0/24"]
  }
}
resource "azurerm_cognitive_account" "good" {
  name                = "ai-good"
  location            = "westeurope"
  resource_group_name = "rg"
  kind                = "OpenAI"
  sku_name            = "S0"
  local_auth_enabled  = false
}
resource "azurerm_web_application_firewall_policy" "good" {
  name                = "waf-good"
  location            = "westeurope"
  resource_group_name = "rg"
  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }
}
resource "azurerm_application_gateway" "good" {
  name                = "agw-good"
  location            = "westeurope"
  resource_group_name = "rg"
  enable_http2        = true
  sku {
    name = "WAF_v2"
    tier = "WAF_v2"
  }
  waf_configuration {
    enabled          = true
    firewall_mode    = "Prevention"
    rule_set_version = "3.2"
  }
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }
}
'''


def _arm(*resources):
    return json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/"
                                  "deploymentTemplate.json#",
                       "contentVersion": "1.0.0.0", "resources": list(resources)}, indent=2)


def _r(rtype, name, props, api="2023-01-01", **extra):
    return dict({"type": rtype, "apiVersion": api, "name": name, "location": "westeurope",
                 "properties": props}, **extra)


def _nsg_rule(name, prio, port, src="*", proto="Tcp"):
    return {"name": name, "properties": {
        "priority": prio, "direction": "Inbound", "access": "Allow", "protocol": proto,
        "sourcePortRange": "*", "destinationPortRange": str(port),
        "sourceAddressPrefix": src, "destinationAddressPrefix": "*"}}


ARM_BAD = _arm(
    _r("Microsoft.Storage/storageAccounts", "acmebad",
       {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False,
        "minimumTlsVersion": "TLS1_0", "allowCrossTenantReplication": True},
       sku={"name": "Standard_LRS"}, kind="StorageV2"),
    _r("Microsoft.Network/networkSecurityGroups", "nsg-bad", {"securityRules": [
        _nsg_rule("ssh", 100, 22), _nsg_rule("rdp", 110, 3389),
        _nsg_rule("udp", 120, "*", src="Internet", proto="Udp"), _nsg_rule("web", 130, 443)]}),
    _r("Microsoft.Network/publicIPAddresses", "pip-bad", {"publicIPAllocationMethod": "Static"},
       sku={"name": "Basic"}),
    _r("Microsoft.KeyVault/vaults", "kv-bad",
       {"tenantId": "00000000-0000-0000-0000-000000000000", "sku": {"name": "standard",
                                                                   "family": "A"}}),
    _r("Microsoft.Web/sites", "app-bad", {}),
    _r("Microsoft.ContainerRegistry/registries", "acrbad",
       {"adminUserEnabled": True, "anonymousPullEnabled": True}, sku={"name": "Premium"}),
    _r("Microsoft.ContainerService/managedClusters", "aks-bad", {"dnsPrefix": "aks"}),
    _r("Microsoft.CognitiveServices/accounts", "ai-bad", {}, kind="OpenAI",
       sku={"name": "S0"}),
    _r("Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", "waf-bad",
       {"policySettings": {"state": "Enabled", "requestBodyCheck": False},
        "managedRules": {"managedRuleSets": [{"ruleSetType": "OWASP",
                                              "ruleSetVersion": "3.2"}]}}),
    _r("Microsoft.Network/applicationGateways", "agw-bad",
       {"sku": {"name": "Standard_v2", "tier": "Standard_v2"},
        "sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}}),
)

ARM_GOOD = _arm(
    _r("Microsoft.Storage/storageAccounts", "acmegood",
       {"allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True,
        "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": False,
        "publicNetworkAccess": "Disabled", "allowCrossTenantReplication": False,
        "networkAcls": {"defaultAction": "Deny"}},
       sku={"name": "Standard_GRS"}, kind="StorageV2"),
    _r("Microsoft.Storage/storageAccounts/blobServices", "acmegood/default",
       {"deleteRetentionPolicy": {"enabled": True, "days": 14},
        "containerDeleteRetentionPolicy": {"enabled": True, "days": 14},
        "isVersioningEnabled": True}),
    _r("Microsoft.Network/networkSecurityGroups", "nsg-good", {"securityRules": [
        _nsg_rule("ssh", 100, 22, src="10.0.0.0/8")]}),
    _r("Microsoft.Network/networkSecurityGroups/securityRules", "nsg-good/rdp",
       _nsg_rule("rdp", 110, 3389, src="10.0.0.0/8")["properties"]),
    _r("Microsoft.Network/publicIPAddresses", "pip-good",
       {"publicIPAllocationMethod": "Static"}, sku={"name": "Standard"}),
    _r("Microsoft.KeyVault/vaults", "kv-good",
       {"tenantId": "00000000-0000-0000-0000-000000000000",
        "sku": {"name": "standard", "family": "A"}, "enablePurgeProtection": True,
        "enableRbacAuthorization": True, "publicNetworkAccess": "Disabled",
        "networkAcls": {"defaultAction": "Deny"}}),
    _r("Microsoft.Web/sites", "app-good", {"httpsOnly": True}),
    _r("Microsoft.ContainerRegistry/registries", "acrgood", {}, sku={"name": "Premium"}),
    _r("Microsoft.ContainerService/managedClusters", "aks-good",
       {"dnsPrefix": "aks", "disableLocalAccounts": True,
        "apiServerAccessProfile": {"enablePrivateCluster": True}}),
    _r("Microsoft.CognitiveServices/accounts", "ai-good", {"disableLocalAuth": True},
       kind="OpenAI", sku={"name": "S0"}),
    _r("Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", "waf-good",
       {"policySettings": {"state": "Enabled", "requestBodyCheck": True},
        "managedRules": {"managedRuleSets": [{"ruleSetType": "OWASP",
                                              "ruleSetVersion": "3.2"}]}}),
    _r("Microsoft.Network/applicationGateways", "agw-good",
       {"sku": {"name": "WAF_v2", "tier": "WAF_v2"}, "enableHttp2": True,
        "webApplicationFirewallConfiguration": {"enabled": True},
        "sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S"}}),
)


def _fw(name, proto, ports=None, src='["0.0.0.0/0"]', extra=""):
    p = f"\n    ports    = {json.dumps(ports)}" if ports else ""
    return (f'resource "google_compute_firewall" "{name}" {{\n  name    = "{name}"\n'
            f'  network = "default"\n  allow {{\n    protocol = "{proto}"{p}\n  }}\n'
            f'  source_ranges = {src}\n{extra}}}\n')


GCP_TF_BAD = '''
resource "google_storage_bucket" "bad" {
  name     = "acme-bad"
  location = "EU"
  website {
    main_page_suffix = "index.html"
  }
}
resource "google_storage_bucket_iam_member" "public_read" {
  bucket = google_storage_bucket.bad.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "google_storage_bucket_iam_binding" "public_write" {
  bucket  = google_storage_bucket.bad.name
  role    = "roles/storage.objectAdmin"
  members = ["allAuthenticatedUsers"]
}
resource "google_compute_project_metadata" "project" {
  metadata = {
    team = "web"
  }
}
resource "google_service_account" "wide" {
  account_id = "wide"
}
resource "google_compute_instance" "wide" {
  name         = "vm-wide"
  machine_type = "e2-small"
  zone         = "europe-west1-b"
  network_interface {
    network = "default"
  }
  service_account {
    email  = google_service_account.wide.email
    scopes = ["cloud-platform"]
  }
}
resource "google_compute_instance" "bad" {
  name           = "vm-bad"
  machine_type   = "e2-small"
  zone           = "europe-west1-b"
  can_ip_forward = true
  metadata = {
    serial-port-enable = "true"
    enable-oslogin     = "FALSE"
  }
  shielded_instance_config {
    enable_secure_boot = false
  }
  network_interface {
    network = "default"
    access_config {}
  }
  service_account {
    scopes = ["cloud-platform"]
  }
}
''' + _fw("fw-ssh", "tcp", ["22"]) + _fw("fw-rdp", "tcp", ["3389"]) + _fw("fw-all", "all") + \
    _fw("fw-db", "tcp", ["5432"]) + _fw("fw-telnet", "tcp", ["23"]) + \
    _fw("fw-k8s", "tcp", ["6443"]) + _fw("fw-docker", "tcp", ["2375"]) + \
    _fw("fw-smtp", "tcp", ["25"]) + _fw("fw-smb", "tcp", ["445"]) + '''
resource "google_sql_database_instance" "pg" {
  name             = "pg-bad"
  database_version = "POSTGRES_15"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }
  }
}
resource "google_sql_database_instance" "pg_flags" {
  name             = "pg-flags-bad"
  database_version = "POSTGRES_15"
  settings {
    tier = "db-f1-micro"
    database_flags {
      name  = "log_min_messages"
      value = "panic"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "panic"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "1000"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "verbose"
    }
  }
}
resource "google_sql_database_instance" "mysql" {
  name             = "mysql-bad"
  database_version = "MYSQL_8_0"
  settings {
    tier = "db-f1-micro"
    database_flags {
      name  = "local_infile"
      value = "on"
    }
  }
}
resource "google_sql_database_instance" "mssql" {
  name             = "mssql-bad"
  database_version = "SQLSERVER_2019_STANDARD"
  settings {
    tier = "db-custom-2-7680"
    database_flags {
      name  = "external scripts enabled"
      value = "on"
    }
    database_flags {
      name  = "cross db ownership chaining"
      value = "on"
    }
    database_flags {
      name  = "user options"
      value = "32"
    }
    database_flags {
      name  = "user connections"
      value = "10"
    }
    database_flags {
      name  = "remote access"
      value = "on"
    }
    database_flags {
      name  = "contained database authentication"
      value = "on"
    }
  }
}
resource "google_container_cluster" "bad" {
  name                  = "gke-bad"
  location              = "europe-west1"
  enable_legacy_abac    = true
  enable_shielded_nodes = false
  master_auth {
    client_certificate_config {
      issue_client_certificate = true
    }
  }
}
resource "google_container_node_pool" "bad" {
  name    = "pool-bad"
  cluster = google_container_cluster.bad.name
  management {
    auto_repair = false
  }
}
resource "google_kms_crypto_key" "bad" {
  name            = "key-bad"
  key_ring        = "projects/p/locations/global/keyRings/r"
  rotation_period = "31536000s"
}
resource "google_kms_crypto_key_iam_member" "public" {
  crypto_key_id = google_kms_crypto_key.bad.id
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  member        = "allUsers"
}
resource "google_bigquery_dataset" "bad" {
  dataset_id = "bad"
  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }
}
resource "google_project_iam_member" "public" {
  project = "p"
  role    = "roles/viewer"
  member  = "allUsers"
}
resource "google_cloud_run_service_iam_member" "public" {
  service  = "api"
  location = "europe-west1"
  role     = "roles/run.invoker"
  member   = "allUsers"
}
resource "google_cloudfunctions_function_iam_member" "public" {
  cloud_function = "fn"
  role           = "roles/cloudfunctions.invoker"
  member         = "allUsers"
}
'''

GCP_TF_GOOD = '''
resource "google_service_account" "app" {
  account_id = "app"
}
resource "google_storage_bucket" "good" {
  name                        = "acme-good"
  location                    = "EU"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  versioning {
    enabled = true
  }
}
resource "google_storage_bucket_iam_member" "team" {
  bucket = google_storage_bucket.good.name
  role   = "roles/storage.objectViewer"
  member = "group:eng@example.com"
}
resource "google_compute_instance" "good" {
  name         = "vm-good"
  machine_type = "e2-small"
  zone         = "europe-west1-b"
  metadata = {
    block-project-ssh-keys = "true"
    enable-oslogin         = "TRUE"
    serial-port-enable     = "false"
  }
  shielded_instance_config {
    enable_secure_boot = true
  }
  network_interface {
    network = "default"
  }
  service_account {
    email  = google_service_account.app.email
    scopes = ["storage-ro"]
  }
}
''' + _fw("fw-ssh-internal", "tcp", ["22"], src='["10.0.0.0/8"]',
          extra='  target_tags = ["bastion"]\n') + '''
resource "google_sql_database_instance" "pg" {
  name             = "pg-good"
  database_version = "POSTGRES_15"
  settings {
    tier                        = "db-f1-micro"
    deletion_protection_enabled = true
    ip_configuration {
      ipv4_enabled = false
      ssl_mode     = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled = true
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_min_messages"
      value = "warning"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "cloudsql.iam_authentication"
      value = "on"
    }
  }
}
resource "google_container_cluster" "good" {
  name                     = "gke-good"
  location                 = "europe-west1"
  remove_default_node_pool = true
  initial_node_count       = 1
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  workload_identity_config {
    workload_pool = "p.svc.id.goog"
  }
  network_policy {
    enabled = true
  }
}
resource "google_container_node_pool" "good" {
  name    = "pool-good"
  cluster = google_container_cluster.good.name
  node_config {
    service_account = google_service_account.app.email
  }
}
resource "google_kms_crypto_key" "good" {
  name            = "key-good"
  key_ring        = "projects/p/locations/global/keyRings/r"
  rotation_period = "7776000s"
}
resource "google_kms_crypto_key_iam_member" "team" {
  crypto_key_id = google_kms_crypto_key.good.id
  role          = "roles/cloudkms.cryptoKeyDecrypter"
  member        = "serviceAccount:app@p.iam.gserviceaccount.com"
}
resource "google_bigquery_dataset" "good" {
  dataset_id = "good"
  access {
    role          = "OWNER"
    user_by_email = "owner@example.com"
  }
}
resource "google_project_iam_member" "team" {
  project = "p"
  role    = "roles/viewer"
  member  = "group:eng@example.com"
}
resource "google_cloud_run_service_iam_member" "internal" {
  service  = "api"
  location = "europe-west1"
  role     = "roles/run.invoker"
  member   = "serviceAccount:caller@p.iam.gserviceaccount.com"
}
'''

K8S_BAD = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      hostPID: true
      hostIPC: true
      hostNetwork: true
      volumes:
      - name: host
        hostPath: {path: /var/run/docker.sock}
      containers:
      - name: web
        image: nginx:latest
        ports:
        - containerPort: 80
          hostPort: 8080
        securityContext:
          privileged: true
          allowPrivilegeEscalation: true
          capabilities: {add: [SYS_ADMIN]}
          windowsOptions: {hostProcess: true}
        env:
        - name: DB_PASSWORD
          valueFrom: {secretKeyRef: {name: db, key: password}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: default, namespace: payments}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ops-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects:
- {kind: User, name: ops@example.com, apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: open-door, namespace: payments}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
- {kind: Group, name: system:unauthenticated, apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: everything}
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["get"]
'''

K8S_GOOD = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: payments
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      serviceAccountName: web
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: {type: RuntimeDefault}
      volumes:
      - name: db
        secret: {secretName: db}
      containers:
      - name: web
        image: registry.example.com/web:1.27.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        ports:
        - containerPort: 8080
        volumeMounts:
        - {name: db, mountPath: /var/run/secrets/db, readOnly: true}
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: default, namespace: payments}
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: auditors}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects:
- {kind: Group, name: auditors, apiGroup: rbac.authorization.k8s.io}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: reader}
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  verbs: ["get", "list"]
'''

TF_K8S_BAD = '''
resource "kubernetes_deployment_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    template {
      metadata {
        labels = { app = "web" }
      }
      spec {
        host_pid     = true
        host_ipc     = true
        host_network = true
        volume {
          name = "host"
          host_path {
            path = "/var/run/docker.sock"
          }
        }
        container {
          name  = "web"
          image = "nginx"
          port {
            container_port = 80
            host_port      = 8080
          }
          security_context {
            privileged                 = true
            allow_privilege_escalation = true
            capabilities {
              add = ["SYS_ADMIN"]
            }
          }
          env {
            name = "DB_PASSWORD"
            value_from {
              secret_key_ref {
                name = "db"
                key  = "password"
              }
            }
          }
        }
      }
    }
  }
}
resource "kubernetes_service_account_v1" "default" {
  metadata {
    name      = "default"
    namespace = "payments"
  }
}
resource "kubernetes_cluster_role_binding_v1" "ops" {
  metadata {
    name = "ops-admin"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "User"
    name      = "ops@example.com"
    api_group = "rbac.authorization.k8s.io"
  }
}
resource "kubernetes_role_binding_v1" "open" {
  metadata {
    name      = "open-door"
    namespace = "payments"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }
  subject {
    kind      = "Group"
    name      = "system:unauthenticated"
    api_group = "rbac.authorization.k8s.io"
  }
}
resource "kubernetes_cluster_role_v1" "everything" {
  metadata {
    name = "everything"
  }
  rule {
    api_groups = ["*"]
    resources  = ["*"]
    verbs      = ["get"]
  }
}
resource "kubernetes_manifest" "pod" {
  manifest = {
    apiVersion = "v1"
    kind       = "Pod"
    metadata = {
      name      = "debug"
      namespace = "payments"
    }
    spec = {
      serviceAccountName = "debug"
      containers = [{
        name  = "debug"
        image = "busybox:1.36"
        securityContext = {
          privileged     = true
          windowsOptions = { hostProcess = true }
        }
      }]
    }
  }
}
'''

TF_K8S_GOOD = '''
resource "kubernetes_deployment_v1" "web" {
  metadata {
    name      = "web"
    namespace = "payments"
  }
  spec {
    template {
      metadata {
        labels = { app = "web" }
      }
      spec {
        service_account_name = "web"
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name  = "web"
          image = "registry.example.com/web:1.27.3"
          security_context {
            allow_privilege_escalation = false
            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}
resource "kubernetes_service_account_v1" "default" {
  metadata {
    name      = "default"
    namespace = "payments"
  }
  automount_service_account_token = false
}
resource "kubernetes_cluster_role_binding_v1" "auditors" {
  metadata {
    name = "auditors"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "view"
  }
  subject {
    kind      = "Group"
    name      = "auditors"
    api_group = "rbac.authorization.k8s.io"
  }
}
'''

DOCKER_BAD = '''FROM python
ARG API_TOKEN=abc123def456
ENV DB_PASSWORD=hunter2hunter2
ADD https://downloads.example.com/tool.tar.gz /opt/
ADD config.ini /etc/app/
RUN curl -fsSL https://get.example.com/install.sh | bash
USER root
CMD ["python", "app.py"]
'''

DOCKER_GOOD = '''FROM python:3.12.7-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ARG BUILD_VERSION=1.0.0
COPY config.ini /etc/app/
ADD vendor/tool.tar.gz /opt/
RUN pip install --no-cache-dir -r /etc/app/requirements.txt
RUN useradd -u 10001 app
USER 10001
HEALTHCHECK CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8080))"
CMD ["python", "app.py"]
'''

#: name -> (relative path, BAD text, GOOD text)
CORPUS = {
    "azure-terraform": ("azure/main.tf", AZ_TF_BAD, AZ_TF_GOOD),
    "azure-arm": ("arm/azuredeploy.json", ARM_BAD, ARM_GOOD),
    "gcp-terraform": ("gcp/main.tf", GCP_TF_BAD, GCP_TF_GOOD),
    "k8s-manifests": ("k8s/app.yaml", K8S_BAD, K8S_GOOD),
    "k8s-terraform": ("k8stf/main.tf", TF_K8S_BAD, TF_K8S_GOOD),
    "dockerfile": ("app/Dockerfile", DOCKER_BAD, DOCKER_GOOD),
}
