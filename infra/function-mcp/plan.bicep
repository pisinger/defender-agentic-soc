targetScope = 'resourceGroup'

param location string
param planName string

// Flex Consumption: Linux Consumption (Y1) does not accept zip deployment from the Azure CLI.
resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: planName
  location: location
  kind: 'functionapp'
  sku: { tier: 'FlexConsumption', name: 'FC1' }
  properties: { reserved: true }
}

output planId string = plan.id
output planName string = plan.name
