# Agentegobernance

## Superficie HTTP y auditoría

La Function App registra únicamente cuatro blueprints HTTP: `EvaluatePrompt`,
`CreateAgent`, `ExecuteRemediation` y `GetFullAudit`. `shared/notifier.py` es
una librería interna para las actas de creación y remediación; no existe una
ruta de notificación ni un tema manual de correo en Copilot Studio. Los errores
de generación o envío de esas actas se registran y no bloquean la operación
principal.

`GetFullAudit` usa `httpx.AsyncClient` y `asyncio.gather` para consultar en
paralelo el catálogo beta de agentes, identidades beta, service principals,
registros de aplicaciones, concesiones OAuth2, Defender Advanced Hunting y
Azure Resource Graph cuando están configurados. Sigue los enlaces
`@odata.nextLink`, consulta asignaciones de aplicaciones y propietarios con
Graph `$batch`, y reconcilia registros por `appId`, Object ID o nombre
normalizado. El caché de inventario vive 600 segundos por instancia de la
Function App; `forceRefresh=true` lo invalida. Las búsquedas y filtros
posteriores se resuelven desde memoria. `limit` (1–500) limita la lista
`agentes`; `totalEncontrados` conserva la cantidad total de coincidencias.

Los filtros son `all`, `riesgo`, `sin_propietario`, `agentes_ia` y
`no_administrados`. La respuesta añade `metricas` y `distribucionPlataforma`, y
mantiene los campos previos para compatibilidad con Copilot Studio. La latencia
de consultas en frío depende de paginación, carga y throttling de Microsoft
Graph; no puede garantizarse un tiempo fijo menor a 12 segundos. El caché reduce
consultas posteriores, pero el tiempo de respuesta también depende de Azure.

El acceso a Microsoft Graph se marca como activo únicamente cuando la concesión
OAuth2 o la asignación de rol de aplicación tiene como recurso el service
principal de Microsoft Graph (`00000003-0000-0000-c000-000000000000`). Los
permisos delegados y de aplicación se muestran por separado. La puntuación usa
el umbral fijo 70; un snapshot local de Defender reemplaza la puntuación
heurística y las aplicaciones deshabilitadas se limitan a 35. El filtro
`no_administrados` indica un propietario de aplicación externo según
`appOwnerOrganizationId`; no equivale por sí solo a una infracción.

La excepción DLP del grupo de gobernanza solo se evalúa cuando
`TRUSTED_USER_AUTH_ENABLED=true` y App Service Authentication está configurado
para autenticar y proteger la Function App. La identidad proviene de
`x-ms-client-principal`, no del parámetro `userId`; se verifica en Graph como
miembro u owner del grupo `ba8dc0c6-368c-41fa-a222-67434d2ec16c`. Si no puede
validarse esa identidad o la pertenencia, se mantiene el bloqueo DLP normal.
Configura el permiso de aplicación Microsoft Graph necesario para comprobar
miembros de grupos y leer sus owners; concede consentimiento administrativo.

El inventario sigue siendo parcial si falta una fuente o permiso. Purview no se
consulta como fuente de inventario y `CloudAppEvents` representa actividad
observada en Defender, no un descubrimiento universal de SaaS.

## Configuración de seguridad

Configura estos valores como *Application Settings* de Azure Function App o desde un almacén de secretos. No guardes los valores reales en el repositorio:

- `AGENT_APPROVAL_HMAC_SECRET`: secreto HMAC de al menos 32 bytes UTF-8.
- `AGENT_APPROVER_EMAILS`: lista separada por comas de correos autorizados para aprobar operaciones.
- `ALLOWED_NOTIFICATION_DOMAINS`: lista separada por comas de dominios exactos autorizados para correo. Por defecto: `coem.co`; no se permiten subdominios automáticamente.

`httpx` está fijado en `requirements.txt` para las llamadas asíncronas de
auditoría. Las identidades Agent ID se consultan mediante
`/beta/servicePrincipals/microsoft.graph.agentIdentity`; ante HTTP 400/404 se
usa como alternativa el filtro `servicePrincipalType eq 'AgentIdentity'`.
Agent 365 Package Management puede responder HTTP 403 cuando la identidad de
aplicación no tiene acceso: el catálogo se marca parcial, pero las fuentes de
Entra ID siguen disponibles.

Los despliegues y remediaciones requieren un token emitido por un servicio de aprobación confiable. El token tiene el formato `base64url(payload JSON).base64url(HMAC-SHA256 del primer segmento)` y el payload JSON compacto debe incluir:

```json
{
  "action": "deploy-agent",
  "targetId": "<Object ID>",
  "detailsSha256": "<SHA-256 de los detalles UTF-8>",
  "approvedBy": "aprobador@coem.co",
  "approvalId": "<identificador de aprobación>",
  "issuedAt": 1795630000,
  "expiresAt": 1795630300
}
```

La firma se calcula sobre el primer segmento codificado, con `AGENT_APPROVAL_HMAC_SECRET`; los segmentos Base64 URL-safe no llevan `=` final. El token debe vencer dentro de los 10 minutos posteriores a su emisión. `approvedBy` debe coincidir con `AGENT_APPROVER_EMAILS`.

Trata estos tokens como autorizaciones temporales: limita su exposición en chats, telemetría y registros, y emítelos solo después de comprobar la identidad del aprobador.

Valores de `action` y `details` que se firman:

- Despliegue: `action=deploy-agent`, `targetId=agentObjectId`, `details=solicitud` después de quitar espacios al inicio y al final.
- Cuarentena: `action=quarantine-agent`, `targetId` es el Object ID resuelto del service principal, `details=softdelete`.
- Eliminación definitiva: `action=hard-delete-agent`, `targetId` es el Object ID resuelto del service principal, `details=harddelete`. Además, la solicitud debe incluir `confirmHardDelete=true`.

`detailsSha256` es el hash hexadecimal SHA-256 de `details.encode("utf-8")`. El repositorio no genera tokens: el servicio firmante debe mantener el secreto y validar la identidad y aprobación antes de emitirlos.

La auditoría unificada inventaría aplicaciones registradas y service principals de Entra ID, identidades AgentIdentity, agentes del catálogo beta de Microsoft 365 Copilot Package Management, permisos delegados y de aplicación; además puede buscar recursos de Azure AI mediante Azure Resource Graph y aplicaciones cloud observadas en `CloudAppEvents` mediante Microsoft Defender XDR Advanced Hunting (ventana máxima de 30 días). Azure cubre tipos concretos de Cognitive Services/Azure OpenAI, proyectos de AI Foundry, Machine Learning y Azure Bot Service. Los indicadores de IA se basan en nombres, descripciones y tipo de recurso: son candidatos, no una certificación. Los filtros soportados son `all`, `riesgo`, `sin_propietario`, `agentes_ia` y `no_administrados`; la búsqueda puntúa tokens en nombre, notas y plataforma, y prioriza una coincidencia exacta de UUID en Object ID, App ID, Bot ID o Environment ID. Si la identidad no está en la caché, se consulta directamente en Graph. Una búsqueda puntual devuelve una ficha de gobernanza con estado, fecha, propietarios, permisos y riesgo. `limit` (1–500) limita la lista devuelta; `totalEncontrados` informa el total de coincidencias aunque exceda ese límite.

El catálogo beta de Package Management requiere una licencia de Microsoft Agent 365 y el permiso de aplicación Microsoft Graph `CopilotPackages.Read.All`. Si no está disponible, el resto del inventario se devuelve con cobertura parcial. Para incorporar agentes de terceros, el administrador debe configurar y sincronizar las plataformas compatibles en Microsoft 365 Admin Center > Agents > Connected platforms; la sincronización es manual. Entre las plataformas documentadas están Amazon Bedrock, Google Vertex AI, Salesforce Agentforce, Databricks Genie y Anthropic Claude Managed Agents. El catálogo no devuelve conectores de Power Platform.

Esto no equivale a descubrir todo el software empresarial: Purview protege, audita y clasifica interacciones de IA, pero no es una API de inventario de aplicaciones; las API de proveedores SaaS tampoco se consultan directamente. Las aplicaciones que no estén registradas en Entra, incluidas en el catálogo de Agent 365 o observadas por Defender no aparecerán. `CloudAppEvents` depende de que Defender for Cloud Apps esté desplegado y reciba datos de los conectores; no es un escaneo universal de red. La cobertura se indica por fuente; una integración ausente o fallida no debe interpretarse como ausencia de aplicaciones.

Configura `AZURE_SUBSCRIPTION_IDS` o `AZURE_MANAGEMENT_GROUP_IDS` para incluir Azure Resource Graph. Asigna al Function App una identidad con acceso Reader a los ámbitos configurados. Defender XDR Advanced Hunting requiere su licencia y consentimiento para el permiso de aplicación Microsoft Graph `ThreatHunting.Read.All`. Los errores de permisos y los servicios no configurados se muestran en la cobertura por fuente, no como inventario completo. El CSV local es únicamente una puntuación auxiliar y su fecha no se verifica. Purview aún no se consulta directamente.

La identidad de Microsoft Graph necesita permisos de aplicación con consentimiento administrativo para leer aplicaciones y service principals; usa además `CopilotPackages.Read.All` (y licencia Agent 365) para el catálogo, y `ThreatHunting.Read.All` para Advanced Hunting. Azure Resource Graph usa un token para `https://management.azure.com/.default` y exige rol Reader en las suscripciones o grupos de administración configurados. Asigna únicamente los permisos mínimos necesarios para las operaciones habilitadas; una falta de permisos se informa por fuente. Consulta la [referencia de permisos de Microsoft Graph](https://learn.microsoft.com/en-us/graph/permissions-reference), [Package Management API](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/api/admin-settings/package/overview), [plataformas conectadas de Agent 365](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms), [Purview para Agent 365](https://learn.microsoft.com/en-us/purview/ai-agent-365), la [API de Advanced Hunting](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0), [Azure Resource Graph](https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview) y la [paginación de consultas](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data).

## Validación local

```powershell
python -m unittest discover -s tests -v
```
