**[Read in English](runbook.md)**

# Qué hacer cuando suena

Esta guía es para quien esté de guardia. Hace falta AWS CloudShell, o una terminal de Linux o Mac con la AWS CLI. Las órdenes son de Bash: en un Mac escribe antes `bash`, y en Windows usa CloudShell. También hace falta un rol que pueda administrar IAM, CloudTrail, EC2 y Auto Scaling. No trabajes con el usuario que sale en el aviso.

> [!NOTE]
> Las órdenes están comprobadas con la referencia de la AWS CLI (versión 2.44, diciembre de 2026). No se han ejecutado en una cuenta real.
>
> Las palabras en MAYÚSCULAS, como `KEY` o `REGION`, se cambian por las del caso. Si una orden que cambia algo no responde nada, ha funcionado.

## 1. ¿Es un robo?

Si el aviso es **The logs went quiet** («los registros se han callado»), empieza por el paso 4, porque puede no haber ningún caso.

Si es cualquier otro, abre la app Key Watch en Splunk, entra en **Cases** y haz clic en la línea de la clave. Debajo salen dos paneles que vas a necesitar después. Antes, dedica dos minutos a mirar tres columnas de esa línea.

![Dos casos en Splunk: el señuelo, y la clave de la web, que está seleccionada. El segundo tiene seis señales, dos direcciones, dos usuarios y trece llamadas distintas.](images/cases.png)

| Mira | Puede ser inocente si |
|---|---|
| `from` | Es la dirección nueva de nuestro servidor o de la oficina |
| `did` | Es lo que esa clave hace todos los días |
| `who` | Quien lleva ese programa coge el teléfono y dice «he sido yo» |

Si en esos dos minutos no contesta nadie, trátalo como un robo. Una clave desactivada por error se vuelve a activar con la misma orden, con `Active` en vez de `Inactive`.

**Ve directo al paso 2** si la clave ha creado algo (en `did` hay una llamada con `Create`), si es el señuelo (`what it was for` dice `decoy`) o si puede administrar usuarios. Esto último no se ve en Splunk, así que, si no lo sabes, haz como si pudiera.

El responsable del servicio es el único que puede pedirte que esperes, y solo si desactivar la clave pararía el negocio. Hazle caso si la clave puede hacer poco y no es ninguno de esos tres casos.

## 2. Desactívala, y con ella todo lo que ha salido de ella

Ejecuta `aws sts get-caller-identity` y comprueba que no has entrado con el usuario del aviso. Después guarda una copia de los usuarios, los roles y sus permisos. Si `last seen` en el caso es de hace menos de media hora, el ladrón puede seguir trabajando: desactívalo todo primero y haz esta copia al final de este paso.

```bash
CASE="case-$(date -u +%Y%m%dT%H%MZ)"; mkdir "$CASE"
aws iam get-account-authorization-details > "$CASE/before.json"
```

El panel **What to switch off** da las órdenes. Hay una por línea, y entre todas cubren las claves, contraseñas, sesiones y roles que han salido de la clave en los últimos 90 días, así que alguna cosa puede ser nuestra. Compara la columna `since` con el `started` del caso. La clave robada no tiene fecha ahí, y su orden se ejecuta siempre. Si `since` es anterior a `started`, esa línea seguramente es nuestra: pregunta a quien la lleve antes de ejecutar la orden. La excepción son las líneas con varias sesiones en la columna `what`. Su fecha es la de la más antigua y otra puede ser del ladrón, así que ejecuta esa orden sin esperar.

![El panel What to switch off, con cuatro líneas: la clave robada, la sesión que se pidió con ella, la clave de support-aws, y su contraseña junto con una sesión de la consola. Cada línea tiene su orden.](images/what-to-switch-off.png)

Haz una captura del panel. Luego la vas a comparar.

Ejecuta primero las órdenes que acaban en `Inactive`. **Después** escribe este archivo, y no antes, porque anula las sesiones pedidas hasta el momento en que lo escribes:

```bash
cat > revoke-before-now.json <<EOF
{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
  "Condition": {"DateLessThan": {"aws:TokenIssueTime": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}}}]}
EOF
```

Ahora ejecuta las demás, por orden. Hay varias porque cada cosa se para de una manera:

| Lo que tiene el ladrón | Lo que lo para |
|---|---|
| La clave robada | Desactivarla. **No para las sesiones que ya pidió con ella**, que pueden durar 36 horas |
| Una sesión del mismo usuario | Una regla en el usuario que rechaza las sesiones pedidas antes de la hora que pone en el archivo |
| Una sesión de un rol | La misma regla en el rol. También echa a todos los demás que lo estén usando, así que avísalos. Si es el rol que usas tú, vuelve a entrar |
| Un usuario que ha creado, o uno nuestro al que le ha cambiado la contraseña | Desactivar la clave que creó y denegarle todo al usuario. Si es nuestro, también se para su programa |
| Un rol que ha creado | Denegarle todo al rol |
| Un rol nuestro que ha abierto a gente de fuera | Volver a poner quién podía usarlo, escribir otra vez `revoke-before-now.json` y, por último, poner la regla de las sesiones |

- **Quién podía usar antes un rol nuestro** está en Terraform, o en Splunk si buscas con fechas lo bastante antiguas: `index=aws eventName IN (CreateRole, UpdateAssumeRolePolicy) requestParameters.roleName=NAME`. Coge el último de antes del robo y guarda solo su `assumeRolePolicyDocument` o su `policyDocument` como `who-could-use-it-before.json`, que es el archivo que pide la orden. No lo saques de `before.json`, porque esa copia es posterior al cambio. AWS lo llama política de confianza, y cada rol tiene la suya. Si hay dos roles, guarda otra vez `who-could-use-it-before.json` con la del segundo antes de ejecutar su orden.
- **El usuario root** no admite reglas. Entra como root, desactiva ahí la clave y sigue con las demás órdenes.
- **`NoSuchEntity`** quiere decir que algo de la orden no existe, y el mensaje dice qué. Un usuario puede tener ahora otro nombre: `aws iam get-access-key-last-used --access-key-id KEY` dice cuál, y hay que repetir todas las órdenes que llevaban el antiguo. Si es una clave o un rol, alguien lo ha borrado ya: apúntalo y sigue.
- **`LimitExceeded`** quiere decir que no cabe otra regla. Esto deniega todo y no ocupa sitio: `aws iam put-user-permissions-boundary --user-name NAME --permissions-boundary arn:aws:iam::aws:policy/AWSDenyAll`. Para un rol es `put-role-permissions-boundary` con `--role-name NAME`.
- **Un rol que lleva por nombre un ARN entero** está en otra cuenta, y desde aquí no se puede parar. Un rol que empieza por `AWSReservedSSO_` se desactiva en IAM Identity Center.

No borres nada todavía. Una clave borrada no vuelve, y su historial se va con ella.

## 3. ¿Ha parado?

Si en `signals` pone `the logs were touched` («han tocado los registros»), haz antes el paso 4. Hasta que vuelvan los registros, Splunk no puede decirte si ha parado.

AWS tarda un rato en aplicar un cambio en todas partes. Un ingeniero midió casi once minutos en los servicios más lentos, así que al principio es normal ver **it is not over yet** («todavía no ha terminado»).

Cuando pase media hora, escribe otra vez `revoke-before-now.json` y repite las órdenes que empiezan por `aws iam put-user-policy`: una sesión pedida en esos minutos es más nueva que la primera regla. Apunta la hora en la zona horaria de `last seen`.

Espera otros quince minutos, porque CloudTrail tarda en registrar lo que pasa. Después recarga la página y haz clic otra vez en la línea, porque los paneles no se actualizan solos:

1. Compara **What to switch off** con tu captura. Si hay una orden nueva, o una clave nueva en `what`, escribe otra vez `revoke-before-now.json` y ejecuta esa orden.
2. Ve a la última página de **Everything it did**, que es donde está lo más reciente. Si una línea dice `it worked` y es posterior a la hora que apuntaste, queda algo abierto: mira qué clave ha sido y vuelve al paso 2. `sts:GetCallerIdentity` no cuenta, porque AWS siempre lo contesta.

## 4. ¿Faltan registros?

Ejecuta la primera orden sola. En su tabla están el `TRAIL_ARN` y la `HOME_REGION` que necesitan las demás.

```bash
aws cloudtrail describe-trails --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail,S3BucketName,TrailARN]' --output table
aws cloudtrail get-trail-status --name TRAIL_ARN --region HOME_REGION
aws cloudtrail get-event-selectors --trail-name TRAIL_ARN --region HOME_REGION
```

Si la segunda dice que `IsLogging` es `false`, vuelve a encenderlo:

```bash
aws cloudtrail start-logging --name TRAIL_ARN --region HOME_REGION
```

El *trail* es lo que manda los registros a Splunk. Puede estar encendido y apuntar menos que antes: lo normal es que `get-event-selectors` diga `All` en `ReadWriteType` y `true` en `IncludeManagementEvents`. También puede mandarlo todo a otro bucket, y eso se ve en la tabla. Para saber qué se cambió, busca en Splunk `index=aws eventName IN (UpdateTrail, PutEventSelectors)`.

Si nuestro *trail* no sale en la tabla, repite la primera orden con `--region` y la región que usamos normalmente, porque un *trail* de una sola región solo sale ahí. Si sigue sin salir, lo han borrado: créalo otra vez en la consola de CloudTrail con el mismo bucket y comprueba que está encendido. Si el aviso nombra `guardduty`, mira en su consola que está encendido y sin filtros ni listas de confianza nuevas.

Lo que Splunk se perdió sigue en AWS durante 90 días, en cada región (los usuarios y las claves, en `us-east-1`):

```bash
aws cloudtrail lookup-events --region REGION --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=KEY
```

Esta orden busca una sola clave, así que repítela con cada una de las del caso. Una clave creada mientras faltaban registros no sale en el caso, pero la llamada que la creó sí está en lo que devuelve la orden. Busca `CreateAccessKey`, `AssumeRole`, `GetSessionToken` y `GetFederationToken`, y lee la clave nueva en `responseElements`. Después repite la orden con esa clave y desactívala como en el paso 2.

Si no hay ningún caso, averigua quién tocó los registros. Ejecuta la misma orden con `AttributeKey=EventName,AttributeValue=StopLogging`, y después con `DeleteTrail`, `UpdateTrail` y `PutEventSelectors`. La clave que lo hizo es tu `KEY`: ve al paso 2. Si nadie los tocó y el *trail* está encendido, mira `LatestDeliveryTime` en lo que devolvió `get-trail-status`. Si es reciente, los registros llegan al bucket y lo que ha fallado es la conexión con Splunk. Si es antiguo, puede que la cuenta solo haya estado tranquila.

## 5. ¿Qué ha dejado?

La lista está en el panel **Everything it did**. Antes de tocar cada cosa, pregunta a quien la lleve: puede haberla hecho un programa nuestro con la misma clave.

- **Usuarios, roles y claves**: ya están parados desde el paso 2. Los que creó el ladrón se borran al cerrar el caso. Un usuario creado sin clave ni contraseña no sale en **What to switch off**: busca `iam:CreateUser` en **Everything it did**.
- **Lo que ya era nuestro antes de que lo tocara el ladrón** también puede faltar ahí: una clave vieja que ha vuelto a activar (`iam:UpdateAccessKey`), o un rol o una contraseña que había creado un programa nuestro (`iam:UpdateAssumeRolePolicy`, `iam:UpdateLoginProfile`). Busca esas tres llamadas y para lo que cambiaron como en el paso 2.
- **Permisos dados a usuarios, grupos o roles nuestros**, y proveedores de identidad nuevos: busca `Attach`, `Detach`, `Put`, `Delete`, `AddUserToGroup`, `Provider`, `TrustAnchor` y `DeactivateMFADevice` en la columna `call`, y deshaz en la consola de IAM lo que nadie reconozca.
- **Una política con una versión nueva**: `aws iam list-policy-versions --policy-arn ARN` las enseña con sus fechas. Vuelve a la de antes con `aws iam set-default-policy-version --policy-arn ARN --version-id vN`.
- **Instancias de EC2**, en todas las regiones y no solo en las nuestras:

```bash
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-instances --region "$r" --output text \
    --query "Reservations[].Instances[].['$r',InstanceId,InstanceType,State.Name,LaunchTime,Tags[?Key=='aws:autoscaling:groupName']|[0].Value]"
done
```

Las del ladrón son las que coinciden con un `ec2:RunInstances` que dice `it worked` en **Everything it did**, por la región, el tipo y la hora. La orden de arriba da la hora en UTC, y el panel, en la zona horaria de `last seen`. Si dudas de alguna, pregunta antes de detenerla.

Si la última columna tiene un nombre y no `None`, esa instancia la creó un grupo de Auto Scaling, y no hay ningún `RunInstances` suyo en el panel. Busca `autoscaling:CreateAutoScalingGroup` o `autoscaling:UpdateAutoScalingGroup` en la misma región, un poco antes. Congela primero el grupo, porque si no eliminará las instancias que tú detengas y arrancará otras. No borres el grupo, porque sus instancias se van con él.

```bash
aws autoscaling suspend-processes --auto-scaling-group-name NAME --region REGION
```

Después, detén las instancias:

```bash
aws ec2 stop-instances --instance-ids ID --region REGION
```

Detenlas y no las elimines, porque el disco es una prueba.

## 6. Pide ayuda

- **AWS**: abre un caso desde la cuenta afectada, en la consola de soporte. Di que es un incidente de seguridad urgente. Se puede con cualquier plan de soporte, y también es donde se habla de los cargos inesperados. No pegues nunca la parte secreta de la clave.
- **Quien decida sobre los datos personales**, si la clave podía leer alguno. En Europa la empresa tiene 72 horas para avisar a la autoridad desde que lo sabe.

## 7. Antes de cerrar el caso

- [ ] Sabemos por dónde salió la clave, y ese sitio está arreglado.
- [ ] El programa vuelve a funcionar, con un rol si está en AWS o en GitHub Actions, para que no haya clave que robar.
- [ ] Se han cambiado todas las contraseñas que la clave podía leer.
- [ ] Está borrado lo que creó el ladrón. La regla de las sesiones se queda al menos 36 horas.
- [ ] Si el ladrón le puso una contraseña a un usuario nuestro, se ha vuelto a cambiar.
- [ ] Después de eso, a los usuarios y roles que son nuestros se les ha quitado `AWSDenyAll` y, si AWS la puso, la política de cuarentena.
- [ ] Las contraseñas y los roles nuestros que cambió el ladrón se han quitado de la lista de Splunk. Si se quedan ahí, lo que hagan cuenta como del ladrón durante 90 días. Un administrador de Splunk ejecuta esto en la página **Search** de Key Watch: `| inputlookup key_family | search NOT born IN ("password of NAME", "role NAME") | outputlookup override_if_empty=false key_family`
- [ ] El registro de claves (`key_register.csv`) está al día.
- [ ] Hemos apuntado a qué hora empezó, cuándo lo supimos, cuándo la desactivamos y cuándo terminó.

## De dónde sale esto

De la [guía de AWS para credenciales robadas](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md), su página para [anular las sesiones de un rol](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) y su artículo para [recuperarse de una clave expuesta](https://repost.aws/articles/ARTdf-AQfbTy--wzQmf2JOOg/managing-exposed-aws-access-keys-part-3-recovery-responding-to-an-exposed-aws-access-key). Los once minutos salen de [410 pruebas de un ingeniero](https://hackernoon.com/i-revoked-aws-credentials-410-times-heres-what-i-found), que probó a borrar la clave y varias clases de reglas. Las reglas como las que se usan aquí tardaron más o menos lo mismo que borrarla.
