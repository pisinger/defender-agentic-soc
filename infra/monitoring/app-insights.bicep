targetScope = 'resourceGroup'

param location string
param appInsightsName string

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  kind: 'web'
  properties: { Application_Type: 'web' }
}

output appInsightsName string = insights.name
output connectionString string = insights.properties.ConnectionString
output resourceId string = insights.id
output appId string = insights.properties.AppId
