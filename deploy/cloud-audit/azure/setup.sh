#!/usr/bin/env bash
# One-time setup for the Azure audit-log feed — reference recipe, P7.1. Run by an admin in
# the customer's tenant with the Azure CLI. Creates:
#   * an Event Hubs namespace, a hub and an "overwatch" consumer group;
#   * Diagnostic Settings streaming to it: the subscription Activity Log (Administrative,
#     Security, Policy), Entra (SignInLogs, NonInteractiveUserSignInLogs, AuditLogs; tenant
#     level, needs an Entra ID P1/P2 licence) and, per vault you list, Key Vault AuditEvent
#     (without it the secret-harvesting rule never sees a read);
#   * the ingest token in Key Vault (read from stdin, never an argument);
#   * the forwarder as a Container Apps job on a 5-minute cron, with a user-assigned
#     identity that can receive from the hub, checkpoint to a blob container and read the
#     token secret.
set -euo pipefail
: "${SUB:?subscription id}" "${RG:?resource group}" "${LOC:?location}"
: "${NS:?event hubs namespace}" "${KV:?key vault holding the ingest token}"
: "${HUB_URL:?https://your-overwatch-hub}" "${SCOPE_UID:?azure.tenant.<tenant id>}"
: "${ACA_ENV:?container apps environment}" "${IMAGE:?forwarder image (forwarder.py + deps)}"
: "${CKPT_ACCOUNT:?storage account for checkpoints}"
HUBNAME=overwatch-audit

az eventhubs namespace create -g "$RG" -n "$NS" -l "$LOC" --sku Standard
az eventhubs eventhub create -g "$RG" --namespace-name "$NS" -n "$HUBNAME" --partition-count 4
az eventhubs eventhub consumer-group create -g "$RG" --namespace-name "$NS" \
  --eventhub-name "$HUBNAME" -n overwatch
RULE=$(az eventhubs namespace authorization-rule show -g "$RG" --namespace-name "$NS" \
  -n RootManageSharedAccessKey --query id -o tsv)

# the subscription Activity Log
az monitor diagnostic-settings subscription create -n overwatch-audit --location "$LOC" \
  --subscription "$SUB" --event-hub-name "$HUBNAME" --event-hub-auth-rule "$RULE" \
  --logs '[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},{"category":"Policy","enabled":true}]'

# Entra (tenant level: microsoft.aadiam)
az rest --method put \
  --url "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/overwatch-audit?api-version=2017-04-01" \
  --body "{\"properties\":{\"eventHubAuthorizationRuleId\":\"$RULE\",\"eventHubName\":\"$HUBNAME\",\"logs\":[{\"category\":\"SignInLogs\",\"enabled\":true},{\"category\":\"NonInteractiveUserSignInLogs\",\"enabled\":true},{\"category\":\"AuditLogs\",\"enabled\":true}]}}"

# Key Vault data-plane reads, per vault
for vault in ${VAULTS:-}; do
  az monitor diagnostic-settings create -n overwatch-audit \
    --resource "$(az keyvault show -n "$vault" --query id -o tsv)" \
    --event-hub "$HUBNAME" --event-hub-rule "$RULE" \
    --logs '[{"category":"AuditEvent","enabled":true}]'
done

echo "paste the MonitorCloud ingest-tier token, then Ctrl-D:" >&2
az keyvault secret set --vault-name "$KV" -n overwatch-ingest-token --file /dev/stdin >/dev/null
SECRET_URI=$(az keyvault secret show --vault-name "$KV" -n overwatch-ingest-token --query id -o tsv)

az identity create -g "$RG" -n overwatch-forwarder
MI_ID=$(az identity show -g "$RG" -n overwatch-forwarder --query id -o tsv)
MI_PRINCIPAL=$(az identity show -g "$RG" -n overwatch-forwarder --query principalId -o tsv)
MI_CLIENT=$(az identity show -g "$RG" -n overwatch-forwarder --query clientId -o tsv)
az role assignment create --assignee "$MI_PRINCIPAL" --role "Azure Event Hubs Data Receiver" \
  --scope "$(az eventhubs eventhub show -g "$RG" --namespace-name "$NS" -n "$HUBNAME" --query id -o tsv)"
az role assignment create --assignee "$MI_PRINCIPAL" --role "Storage Blob Data Contributor" \
  --scope "$(az storage account show -g "$RG" -n "$CKPT_ACCOUNT" --query id -o tsv)"
az role assignment create --assignee "$MI_PRINCIPAL" --role "Key Vault Secrets User" \
  --scope "$(az keyvault show -n "$KV" --query id -o tsv)"
az storage container create --account-name "$CKPT_ACCOUNT" -n overwatch-checkpoints --auth-mode login

az containerapp job create -g "$RG" -n overwatch-audit-forwarder --environment "$ACA_ENV" \
  --trigger-type Schedule --cron-expression "*/5 * * * *" --replica-timeout 300 \
  --image "$IMAGE" --mi-user-assigned "$MI_ID" \
  --secrets "overwatch-ingest-token=keyvaultref:${SECRET_URI},identityref:${MI_ID}" \
  --env-vars "OW_INGEST_TOKEN=secretref:overwatch-ingest-token" "OW_HUB_URL=$HUB_URL" \
             "OW_SCOPE_UID=$SCOPE_UID" "OW_PERIOD=300" "AZURE_CLIENT_ID=$MI_CLIENT" \
             "OW_EVENTHUB_NAMESPACE=$NS.servicebus.windows.net" "OW_EVENTHUB_NAME=$HUBNAME" \
             "OW_CONSUMER_GROUP=overwatch" \
             "OW_CHECKPOINT_ACCOUNT_URL=https://$CKPT_ACCOUNT.blob.core.windows.net" \
             "OW_CHECKPOINT_CONTAINER=overwatch-checkpoints"
