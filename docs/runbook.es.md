**[Read in English](runbook.md)**

# Qué hacer cuando suena

Hace falta AWS CloudShell, o Bash con la AWS CLI en Linux o Mac, y un rol que administre IAM, CloudTrail, EC2 y Auto Scaling. No trabajes nunca con el usuario del aviso.

Cambia las palabras en MAYÚSCULAS por las del caso. Si una orden que cambia algo no responde nada, ha funcionado. Las he comprobado con la referencia de la AWS CLI (2.44, diciembre de 2026), nunca en una cuenta real.

## 1. ¿Es un robo?

Si el aviso es **The logs went quiet**, ve al paso 4.

Si es otro, abre Key Watch en Splunk, entra en **Cases** y haz clic en la clave. Mira estas columnas, dos minutos como mucho.

![Casos en Splunk, con el señuelo en la primera línea y la clave de la web seleccionada en la segunda.](images/cases.png)

| Columna | Puede ser inocente si |
|---|---|
| `from` | Es una dirección nueva de nuestro servidor o de la oficina |
| `did` | Es lo que hace esa clave todos los días |
| `who` | Llamas a quien lleva ese programa y ha sido él |

Si no contesta nadie, es un robo. Una clave desactivada por error se recupera con la misma orden y `Active`.

**Ve directo al paso 2** si:

- En `did` hay una llamada con `Create`.
- `what it was for` dice `decoy`.
- La clave puede administrar usuarios, o no lo sabes (Splunk no lo enseña).

Si no, quien lleva el servicio puede pedirte que esperes, siempre que desactivarla pare el negocio y la clave pueda hacer poco.

## 2. Desactiva la clave y todo lo que ha salido de ella

Ejecuta `aws sts get-caller-identity` y comprueba que no eres el usuario del aviso.

Guarda una copia de usuarios, roles y permisos. Si `last seen` es de hace menos de media hora, déjalo para el final del paso.

```bash
CASE="case-$(date -u +%Y%m%dT%H%MZ)"; mkdir "$CASE"
aws iam get-account-authorization-details > "$CASE/before.json"
```

**What to switch off** tiene una orden por línea. Haz una captura para el paso 3.

![El panel What to switch off con cuatro líneas, cada una con su orden.](images/what-to-switch-off.png)

Alguna puede ser nuestra. Mira `since`:

- Anterior al `started` del caso: pregunta a quien la lleve antes de ejecutar la orden.
- Vacío: es la clave robada. Se ejecuta siempre.
- Con varias sesiones en `what`: la fecha es solo la de la más antigua. Ejecútala sin preguntar.

Primero ejecuta las órdenes que acaban en `Inactive`. **Solo después** escribe este archivo, que anula las sesiones pedidas hasta ese momento:

```bash
cat > revoke-before-now.json <<EOF
{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
  "Condition": {"DateLessThan": {"aws:TokenIssueTime": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}}}]}
EOF
```

Ahora ejecuta las demás, por orden:

- **Desactivar una clave no para sus sesiones**, que pueden durar 36 horas. Las paran las órdenes con ese archivo.
- En un rol, echan a todos los que lo estén usando. Avísalos. Si es tu propio rol, vuelve a entrar.
- Denegarle todo a un usuario nuestro también para su programa.
- En un rol nuestro abierto a gente de fuera, vuelve a poner quién podía usarlo, escribe otra vez `revoke-before-now.json` y solo entonces ejecuta la orden de sus sesiones.

Si una orden da problemas:

- **Quién podía usar un rol nuestro** (su política de confianza) está en Terraform, o en Splunk con fechas lo bastante antiguas: `index=aws eventName IN (CreateRole, UpdateAssumeRolePolicy) requestParameters.roleName=NAME`. Coge el último de antes del robo y guarda solo su `assumeRolePolicyDocument` o `policyDocument` como `who-could-use-it-before.json`. `before.json` no vale, es posterior al cambio. Con dos roles, guarda en ese archivo la política del segundo antes de ejecutar su orden.
- **El usuario root**: entra como root, desactiva ahí la clave y sigue.
- **`NoSuchEntity`**: el mensaje dice qué no existe. Un usuario puede tener otro nombre. Lo da `aws iam get-access-key-last-used --access-key-id KEY`. Repite con el nuevo todas las órdenes que llevaban el antiguo. Una clave o un rol ya están borrados: apúntalo y sigue.
- **`LimitExceeded`**: no cabe otra regla. Deniega todo con `aws iam put-user-permissions-boundary --user-name NAME --permissions-boundary arn:aws:iam::aws:policy/AWSDenyAll`. Para un rol, `put-role-permissions-boundary` con `--role-name NAME`.
- **Un rol que se llama como un ARN entero** es de otra cuenta y desde aquí no se para. Los `AWSReservedSSO_` se desactivan en IAM Identity Center.

No borres nada todavía. Una clave borrada no se recupera, y se pierde su historial.

## 3. ¿Ha parado?

Si en `signals` pone `the logs were touched`, haz antes el paso 4.

1. Espera media hora. Un cambio puede tardar [casi once minutos](https://hackernoon.com/i-revoked-aws-credentials-410-times-heres-what-i-found) en llegar a todo AWS, y al principio es normal ver **it is not over yet**.
2. Escribe otra vez `revoke-before-now.json` y repite las órdenes que empiezan por `aws iam put-user-policy`, porque puede haber sesiones más nuevas. Apunta la hora, en la zona horaria de `last seen`.
3. Espera otros quince minutos por CloudTrail. Recarga la página y haz clic otra vez en la línea.
4. Compara **What to switch off** con tu captura. Si hay una orden nueva, o una clave nueva en `what`, escribe otra vez `revoke-before-now.json` y ejecuta esa orden.
5. Ve a la última página de **Everything it did**. Si una línea dice `it worked` después de la hora que apuntaste, mira qué clave ha sido y vuelve al paso 2. `sts:GetCallerIdentity` no cuenta.

## 4. ¿Faltan registros?

Ejecuta la primera orden sola. En su tabla están el `TRAIL_ARN` y la `HOME_REGION` de las demás.

```bash
aws cloudtrail describe-trails --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail,S3BucketName,TrailARN]' --output table
aws cloudtrail get-trail-status --name TRAIL_ARN --region HOME_REGION
aws cloudtrail get-event-selectors --trail-name TRAIL_ARN --region HOME_REGION
```

Si `IsLogging` es `false`, enciéndelo:

```bash
aws cloudtrail start-logging --name TRAIL_ARN --region HOME_REGION
```

- `get-event-selectors` tiene que decir `All` en `ReadWriteType` y `true` en `IncludeManagementEvents`, y el bucket de la tabla tiene que ser el nuestro. Lo que se cambió sale en Splunk con `index=aws eventName IN (UpdateTrail, PutEventSelectors)`.
- Si nuestro *trail* no está en la tabla, repite la primera orden con `--region` y nuestra región de siempre. Si sigue sin salir, créalo otra vez en la consola de CloudTrail con el mismo bucket y comprueba que está encendido.
- Si el aviso nombra `guardduty`, mira en su consola que está encendido, sin filtros ni listas de confianza nuevas.

Lo que Splunk se perdió sigue en AWS 90 días, por región (usuarios y claves, en `us-east-1`):

```bash
aws cloudtrail lookup-events --region REGION --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=KEY
```

Repítela con cada clave del caso. Si encuentras `CreateAccessKey`, `AssumeRole`, `GetSessionToken` o `GetFederationToken`, la clave nueva está en `responseElements`. Repite la orden con ella y desactívala como en el paso 2.

**Si no hay ningún caso**, ejecuta la misma orden con `AttributeKey=EventName,AttributeValue=StopLogging`, y después con `DeleteTrail`, `UpdateTrail` y `PutEventSelectors`. La clave que lo hizo es tu `KEY`: ve al paso 2.

Si nadie los tocó y el *trail* está encendido, mira `LatestDeliveryTime` en `get-trail-status`. Si es reciente, ha fallado la conexión con Splunk. Si es antiguo, puede que la cuenta solo haya estado tranquila.

## 5. ¿Qué ha dejado?

Míralo en **Everything it did**. Pregunta antes de tocar nada, porque puede ser un programa nuestro con la misma clave.

- **Los usuarios, roles y claves que creó** ya están parados desde el paso 2. Un usuario sin clave ni contraseña no sale en **What to switch off**: busca `iam:CreateUser`.
- **Lo nuestro que haya cambiado** también puede faltar ahí. Busca `iam:UpdateAccessKey`, `iam:UpdateAssumeRolePolicy` y `iam:UpdateLoginProfile`, y para lo que cambiaron como en el paso 2.
- **Permisos y proveedores de identidad**: busca `Attach`, `Detach`, `Put`, `Delete`, `AddUserToGroup`, `Provider`, `TrustAnchor` y `DeactivateMFADevice` en `call`. Deshaz en la consola de IAM lo que nadie reconozca.
- **Una política con una versión nueva**: `aws iam list-policy-versions --policy-arn ARN` da las fechas. Se vuelve atrás con `aws iam set-default-policy-version --policy-arn ARN --version-id vN`.
- **Instancias de EC2**, en todas las regiones:

```bash
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-instances --region "$r" --output text \
    --query "Reservations[].Instances[].['$r',InstanceId,InstanceType,State.Name,LaunchTime,Tags[?Key=='aws:autoscaling:groupName']|[0].Value]"
done
```

Las del ladrón coinciden con un `ec2:RunInstances` que dice `it worked`, por región, tipo y hora (aquí en UTC, en el panel en la zona de `last seen`). Si dudas, pregunta antes de detener una.

Si la última columna no es `None`, la instancia es de un grupo de Auto Scaling. Busca `autoscaling:CreateAutoScalingGroup` o `autoscaling:UpdateAutoScalingGroup` en esa región, un poco antes. Congela primero el grupo, o eliminará las instancias que detengas y arrancará otras. No borres el grupo, porque sus instancias se van con él.

```bash
aws autoscaling suspend-processes --auto-scaling-group-name NAME --region REGION
```

Después, detenlas. No las elimines, porque el disco es una prueba.

```bash
aws ec2 stop-instances --instance-ids ID --region REGION
```

## 6. Pide ayuda

- **AWS**: abre un caso en la consola de soporte, desde la cuenta afectada. Vale cualquier plan. Di que es un incidente de seguridad urgente. Los cargos inesperados también se hablan ahí. No pegues nunca la parte secreta de la clave.
- **Quien decida sobre los datos personales**, si la clave podía leer alguno. En Europa hay 72 horas para avisar a la autoridad desde que se sabe.

## 7. Antes de cerrar el caso

- [ ] Sabemos por dónde salió la clave, y ese sitio está arreglado.
- [ ] El programa vuelve a funcionar, con un rol en vez de una clave si está en AWS o en GitHub Actions.
- [ ] Están cambiadas todas las contraseñas que la clave podía leer.
- [ ] Está borrado lo que creó el ladrón. La regla de las sesiones se queda 36 horas como mínimo.
- [ ] Si el ladrón le puso contraseña a un usuario nuestro, se ha vuelto a cambiar.
- [ ] Después de eso, nuestros usuarios y roles ya no tienen `AWSDenyAll` ni la política de cuarentena de AWS.
- [ ] Las contraseñas y los roles nuestros que cambió el ladrón ya no están en la lista de Splunk, o contarán como suyos 90 días. Un administrador de Splunk ejecuta esto en **Search**, en Key Watch: `| inputlookup key_family | search NOT born IN ("password of NAME", "role NAME") | outputlookup override_if_empty=false key_family`
- [ ] El registro de claves (`key_register.csv`) está al día.
- [ ] Están apuntadas las horas de cuando empezó, lo supimos, la desactivamos y terminó.

Documentos de AWS: [credenciales robadas](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md), [sesiones de un rol](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) y [claves expuestas](https://repost.aws/articles/ARTdf-AQfbTy--wzQmf2JOOg/managing-exposed-aws-access-keys-part-3-recovery-responding-to-an-exposed-aws-access-key).
