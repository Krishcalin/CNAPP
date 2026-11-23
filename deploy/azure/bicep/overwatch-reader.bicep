// MonitorCloud reader, the Azure Resource Manager half: Reader at this management group for
// MonitorCloud's service principal. Deploy it at the Tenant Root Group so every subscription
// inherits it, including ones created later. The Microsoft Graph permissions come from
// admin consent (the console's consent link), not from ARM, so this template grants none.
// Nothing here can write.
//
//   az deployment mg create --management-group-id <tenant-id> --location <region> \
//     --template-file overwatch-reader.bicep --parameters principalId=<object-id>
targetScope = 'managementGroup'

@description('Object id of the MonitorCloud service principal in this tenant (Enterprise applications, MonitorCloud, Object ID). Admin consent creates it.')
param principalId string

@description('Also grant Security Reader (Defender for Cloud assessments). Off by default: nothing MonitorCloud reads today needs it.')
param grantSecurityReader bool = false

// Built-in role definition ids, the same in every tenant and cloud.
var reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var securityReader = '39bc4728-0917-49c7-9d2c-d95423bc2eb4'
var roles = grantSecurityReader ? [reader, securityReader] : [reader]

resource assignments 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for role in roles: {
  name: guid(managementGroup().id, principalId, role)
  properties: {
    roleDefinitionId: tenantResourceId('Microsoft.Authorization/roleDefinitions', role)
    principalId: principalId
    principalType: 'ServicePrincipal'
  }
}]

output roleAssignmentIds array = [for (role, i) in roles: assignments[i].id]
