**[Read in English](README.md)**

# stolen-aws-keys

[![ci](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml/badge.svg)](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml)

Una clave de acceso es la contraseña con la que un programa entra en Amazon Web Services (AWS). Quien roba una puede crear más claves con ella, y esas siguen funcionando cuando se desactiva la robada. Esto es una app para Splunk Enterprise que detecta el robo, **sigue las claves y las sesiones que salieron de la primera** y escribe las órdenes que hay que ejecutar para desactivarlas.

> [!IMPORTANT]
> La empresa del ejemplo, Lumen Electrical, y sus claves son inventadas. La app se ejecuta en un Splunk de verdad con cada cambio, pero nunca ha vigilado una cuenta de AWS real. [Más abajo](#qué-se-comprueba) puedes ver cómo se prueba.

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/family-es-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/family-es-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/family-es-light-mobile.png">
  <img src="docs/images/family-es-light.png" alt="El ladrón encuentra la clave de las fotos dentro de una imagen de Docker. Con ella crea una sesión que dura 36 horas y un administrador nuevo llamado support-aws. Ese usuario tiene una clave, que usa para servidores en Sídney y un modelo de IA, y una contraseña, con la que entra en la consola e intenta parar los registros. Todo acaba en un solo caso, y un informe dice qué hay que desactivar.">
</picture>

[Un robo](#un-robo-minuto-a-minuto) · [Cuatro decisiones](#cuatro-decisiones-y-por-qué) · [Las búsquedas](#qué-busca) · [Qué se comprueba](#qué-se-comprueba) · [Usarlo](#usarlo) · [Límites](#lo-que-no-ve)

## Un robo, minuto a minuto

La web de Lumen Electrical tiene una clave para guardar las fotos de sus clientes. Nadie la limitó a las fotos, así que también puede crear usuarios. Alguien la deja dentro de una imagen de Docker y publica la imagen.

| Minuto | Qué pasa |
|---|---|
| 0 | Un programa que busca claves la prueba (`GetCallerIdentity`). Funciona |
| 1 | Pregunta cuánto correo podría mandar, qué usuarios hay y qué almacenes de archivos (`GetSendQuota`, `ListUsers`, `ListBuckets`) |
| 5 | Pide **una sesión que dura 36 horas** (`GetFederationToken`), por si desactivan la clave |
| 6 | Crea un usuario que se llama `support-aws`, lo hace administrador y le pone una clave y una contraseña |
| 12 | Entra en la consola con esa contraseña. Dos minutos después intenta parar los registros (`StopLogging`), pero una regla de la organización no le deja |
| 19 | Intenta arrancar servidores grandes en Sídney y São Paulo (`RunInstances`) |
| 22 | Usa un modelo de IA que paga la empresa (`Converse`) |
| 29 | Quien está de guardia desactiva la clave robada, y nada más |
| 38 | **La sesión y el usuario nuevo siguen funcionando** |

Los pasos salen de informes publicados de robos reales, como [este de Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/), para la sesión, el usuario nuevo y la consola, y [este de Sysdig](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes), para los servidores grandes y los modelos de IA. El orden y los minutos son míos.

El primer aviso debería llegar unos diez minutos después de que el ladrón use la clave por primera vez, porque CloudTrail, el registro donde AWS apunta lo que se hace en la cuenta, tarda unos cinco en entregar cada evento, y las búsquedas se lanzan cada cinco. Lo he calculado con los horarios y no lo he medido en una cuenta real.

La última línea de la tabla es la razón de este proyecto. Para este caso, el informe **What to switch off** («qué desactivar») da cuatro órdenes. La primera y la tercera desactivan las dos claves. La segunda corta las sesiones que se pidieron con la clave robada. La cuarta le prohíbe todo al usuario nuevo, también si entra con la contraseña.

```text
aws iam update-access-key --user-name web-photos --access-key-id AKIAWEBPHOTOSEXAMPLE --status Inactive
aws iam put-user-policy --user-name web-photos --policy-name RevokeOldSessions --policy-document file://revoke-before-now.json
aws iam update-access-key --user-name support-aws --access-key-id AKIATHIEFMADEEXAMPLE --status Inactive
aws iam attach-user-policy --user-name support-aws --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
```

[La guía para quien está de guardia](docs/runbook.es.md) dice en qué orden se ejecutan y cómo se escribe el archivo que necesita la segunda. He comprobado las órdenes con la referencia de la AWS CLI, pero no las he ejecutado en una cuenta real.

Así empieza el caso en Splunk. Las llamadas marcadas en amarillo vienen de una dirección que no está apuntada para esa clave. Las dos primeras son de la web haciendo su trabajo.

![Una tabla de Splunk con todas las llamadas, por orden. Las dos primeras vienen del servidor de la web. Desde la tercera, la dirección es 192.0.2.66, en amarillo: pregunta quién es, saca la lista de usuarios, pide una sesión, crea support-aws, lo hace administrador y le pone una clave y una contraseña. Las últimas son de support-aws, y la última de todas, StopLogging, dice AccessDenied.](docs/images/everything-it-did.png)

## Cuatro decisiones, y por qué

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-es-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-es-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/flow-es-light-mobile.png">
  <img src="docs/images/flow-es-light.png" alt="CloudTrail dice qué se hace en AWS y con qué clave. La empresa escribe en el registro de claves para qué es cada una. Siete búsquedas leen lo que apunta CloudTrail, una de ellas con el registro al lado, y cada una deja una línea con un peso. Otra guarda la familia: qué clave o sesión salió de cuál. Un caso por robo suena cuando los pesos suman dos, y quien está de guardia decide y desactiva.">
</picture>

### 1. Cada clave tiene escrito su trabajo

Una empresa pequeña tiene pocas claves, y alguien sabe para qué es cada una. Eso se escribe en un archivo:

```csv
access_key_id,iam_user,job,services,fixed_place
AKIAWEBPHOTOSEXAMPLE,web-photos,The website saves customers' photos,s3,yes
AKIASPAREKEYSEXAMPLE,old-invoices,decoy,,no
```

La clave de las fotos se tiene que usar desde el servidor de la web y solo para archivos. Si alguien la usa desde otra dirección, el aviso suena a la primera. Si le pide a AWS otra cosa, es una señal más débil y hace falta otra para que suene. No hay que pasar semanas aprendiendo qué es lo normal.

La segunda clave es un señuelo: no la usa ningún programa, así que quien la use ha estado mirando donde no debía.

A cambio, hay que mantener el archivo al día. Con cientos de claves no lo haría así.

[`app/lookups/key_register.csv`](app/lookups/key_register.csv)

### 2. Un caso por cada robo

El robo de arriba hace saltar cinco de las siete búsquedas. Si cada una mandara su mensaje, quien está de guardia tendría que deducir que todos hablan de lo mismo.

Por eso las búsquedas no mandan mensajes. Cada una deja una línea en un índice, con un peso de 1 o de 2. El aviso suena cuando las líneas de un mismo robo suman dos: una señal fuerte basta, y una débil necesita otra de distinta clase. Vuelve a sonar si pasa algo de otra clase, y cada cuatro horas mientras el robo sigue.

[`alerts/one-case-per-theft`](alerts/one-case-per-theft)

### 3. El caso es de la primera clave

Cuando una clave crea otra, CloudTrail apunta las dos. Una búsqueda guarda la lista de qué clave o sesión salió de cuál, y el aviso la recorre hacia atrás hasta la clave robada. Por eso lo que hace `support-aws` en Sídney sale en el caso de la clave de las fotos.

En 2018 Splunk preparó un robo en una empresa inventada, para una competición, y más tarde publicó los registros. En ellos, la clave filtrada hizo 9 llamadas y la sesión que el ladrón pidió con ella hizo 637. Un aviso que solo mirara la clave habría visto 9 de esas 646 llamadas.

[`family`](family)

### 4. Mira cuándo llegó el evento

CloudTrail tarda unos cinco minutos en entregar un evento, y a veces bastante más. Una búsqueda que pregunta «qué ha pasado en los últimos diez minutos» se pierde los que llegan tarde. Estas preguntan qué **ha llegado a Splunk** en los últimos diez («mirando por ahí», en la última hora), aunque pasara hasta una semana antes.

[`app/default/macros.conf`](app/default/macros.conf)

## Qué busca

| Búsqueda | Qué detecta |
|---|---|
| [Fuera de su trabajo](signals/outside-its-job) | Una clave usada desde otro sitio o para otra cosa, el señuelo, o una clave que nadie apuntó |
| [La han encontrado otros](signals/found-by-others) | AWS ha encontrado la clave en público, o GitHub la ha encontrado en un repositorio y ha probado si funciona |
| [Mirando por ahí](signals/looking-around) | Muchas preguntas distintas en una hora, o muchos rechazos distintos |
| [Una entrada nueva](signals/new-way-in) | Alguien que no está en la lista de administradores crea un usuario, una clave, una contraseña o un rol, cambia los permisos de alguno, o pide una sesión con `GetSessionToken` o `GetFederationToken` |
| [Han tocado los registros](signals/logs-off) | CloudTrail o GuardDuty parado, borrado o cambiado |
| [Algo que nunca usamos](signals/never-used-here) | Un cambio en un servicio o una región donde la empresa no tiene nada |
| [Todavía no ha terminado](signals/not-over-yet) | Algo que salió de la clave sigue funcionando después de desactivarla |

Pesan 2 el señuelo, una clave usada desde otro sitio, una clave que han encontrado otros, los registros tocados y una clave del usuario root que nadie ha apuntado en `key_register.csv`. «Todavía no ha terminado» pesa 2 si las demás señales de esa clave en los últimos 30 días suman dos, y 1 si no, porque un cambio de clave normal también deja sesiones abiertas. Todo lo demás pesa 1.

La carpeta de cada búsqueda dice cuándo se puede equivocar y sus técnicas de MITRE ATT&CK, y tiene los casos con los que se prueba. Aparte de estas, [otro aviso](alerts/logs-went-quiet) suena cuando el evento más reciente tiene más de una hora, porque entonces las búsquedas tampoco ven nada.

## Qué se comprueba

Las pruebas se ejecutan con cada cambio, en una máquina limpia. Usan Splunk Enterprise 10.4.6, menos la de la última fila, que no lo necesita. El robo de 2018 es una descarga de 335 MB, así que ese solo se prueba cuando un cambio llega a `main` y una vez al mes:

| Lo que dice aquí | Cómo se comprueba |
|---|---|
| Cada búsqueda ve lo que tiene que ver y nada más | [161 casos inventados](tests/test_searches.py), de robos y de días normales |
| Las pruebas sirven de algo | [169 errores hechos a propósito](tests/spoil.py), de uno en uno: un nombre que falta en una lista, un límite demasiado alto. Alguna prueba tiene que darse cuenta de cada uno |
| Funciona de principio a fin | [Dos robos a la vez](tests/test_theft.py), el de arriba y alguien que prueba el señuelo, en mitad de un día normal. Splunk lanza solo cada búsqueda a su hora, con la app tal y como se instala. Los avisos tienen que salir de Splunk, un caso por cada robo, sin repetirse ni mencionar a nadie más |
| Aguanta registros que no he escrito yo | Cuatro de las siete búsquedas pasan por [18.298 eventos](tests/outside.json) que publica Splunk de sus propias cuentas de prueba, sin saber nada de esas cuentas |
| Encuentra un robo que preparó otro | [Boss of the SOC v3](tests/test_bots.py), la competición de 2018. Pasan por él seis de las siete búsquedas, todas menos «algo que nunca usamos». Sale un solo caso, el de la clave filtrada |
| Los eventos inventados se parecen a los reales | [Comparados campo por campo](tests/test_shapes.py) con registros reales publicados por Splunk y Datadog. Lo que no sale en esos registros está [en una lista](tests/shapes.json). Los nombres de las llamadas se comprueban con los que publica AWS |

Los eventos inventados solo cubren los casos que se me ocurrieron. Antes de pasar los registros de 2018 tuve que añadir una línea al registro de claves, la de la clave con la que el propio Splunk lee la cuenta. Sin ella sale un segundo caso, falso.

En los otros registros de Splunk, «mirando por ahí» señaló dos escáneres de seguridad, como debía, y también a un administrador que estaba montando un laboratorio con Terraform. «Una entrada nueva» señaló a todos los que creaban claves, porque nadie le había dicho quiénes eran los administradores. Cada una de esas señales pesa 1, pero una empresa real tendría que rellenar sus listas y ajustar los límites. No sé cada cuánto se equivocaría allí.

## Usarlo

Hace falta Splunk Enterprise y que ya le llegue CloudTrail, por ejemplo con el Splunk Add-on for AWS. Si nadie lo ha cambiado, Splunk solo lee los campos de los primeros 5.000 caracteres de cada evento y no avisa de que falta el resto. Sube antes ese límite: [este es el que usan las pruebas](tests/lab/default/limits.conf).

1. Cambia los tres primeros ajustes de [`macros.conf`](app/default/macros.conf): dónde está CloudTrail, quién administra los usuarios (también quien esté de guardia) y cuánto puede durar un silencio. A un administrador que trabaja con una clave fija solo se le reconoce desde los sitios apuntados en `key_places.csv`.
2. Rellena tres archivos de [`app/lookups`](app/lookups): `key_register.csv` (tus claves), `key_places.csv` (desde dónde se usan) y `what_we_use.csv` (los servicios que usas y en qué región). Antes de que una clave empiece a usar un servicio nuevo, apúntalo en el primer archivo y en el tercero. Si no, sonará el aviso cuando esa clave cambie algo allí.
3. Crea el índice `key_watch`, instala la carpeta `app` con el nombre `key_watch` y elige a dónde van sus dos avisos: **One case per theft** (un caso por robo) y **The logs went quiet** (los registros se han callado). Hasta que lo hagas, solo salen en la lista de alertas de Splunk. Si más adelante instalas la app otra vez, conserva el `lookups/key_family.csv` que hay en el servidor, porque recuerda qué clave salió de cuál.

Para verlo funcionar sin AWS hace falta Docker en Linux con un procesador Intel o AMD, Python 3.11 o más nuevo, y pipx. Solo lo he probado en Ubuntu. **`start.sh` acepta en tu nombre la licencia de Splunk y sus [condiciones generales](https://www.splunk.com/en_us/legal/splunk-general-terms.html)**, así que léelas antes:

```bash
git clone https://github.com/fernandoirun/stolen-aws-keys
cd stolen-aws-keys
export SPLUNK_PASSWORD='una-que-te-inventes'
./tests/start.sh
pipx run --spec pytest pytest tests/test_theft.py
```

Tarda unos veinte minutos. Después el caso está en `http://localhost:8000`, en la app Key Watch, con el usuario `admin`.

## Lo que no ve

- **Lo que pasa con cada archivo.** CloudTrail no apunta quién lee o borra cada archivo de S3, ni quién manda cada correo, si no se paga aparte. Si el ladrón solo copia o borra las fotos, esto no dice nada.
- **Un robo desde el mismo sitio.** Si entran en el servidor de la web y usan allí su clave, para archivos, todo parece normal. Pasa lo mismo si [falsifican su dirección](https://www.hunters.security/en/blog/hunters-research-detecting-obfuscated-attacker-ip-in-aws) desde una red de AWS suya, o si la clave no tiene un sitio fijo, como la que usa GitHub Actions.
- **Un robo justo después de una falsa alarma.** Durante cuatro horas, el mismo tipo de cosa con la misma clave no vuelve a sonar.
- **Un ladrón lento.** Las señales de un robo se suman si llegan en siete días. A los 90 olvida qué clave salió de cuál, y «todavía no ha terminado» solo mira las claves desactivadas en los últimos 30.
- **Las cadenas largas de claves.** Va de cada clave a la que la creó, ocho pasos como mucho. Si el ladrón crea un usuario con CloudFormation, o desde una función o un servidor que usa un rol que ya tenías, ese usuario empieza un caso propio.
- **Lo que había creado un programa tuyo.** Si un programa que no está en la lista de administradores crea un rol o una contraseña, y el ladrón lo cambia después, sigue a nombre de ese programa. Pasa lo mismo con una clave vieja tuya que el ladrón vuelve a activar, porque no salió de la robada. La guía dice cómo buscarlo.
- **Una sesión robada sin su clave**, del navegador de alguien o de un servidor. Desde dónde se usa y cuántas cosas distintas pregunta solo se mira en las claves fijas, las que empiezan por `AKIA`. En una sesión solo se notan los rechazos, los usuarios y claves nuevos, los registros y los servicios que nunca usas. Lo que crea la sesión de navegador de un administrador se toma como trabajo suyo.
- **El sitio donde se guardan los registros.** Nota los cambios en CloudTrail, pero no en el bucket donde CloudTrail deja los archivos.
- **IAM Identity Center.** Quien se añade ahí puede entrar en la cuenta, y ninguna búsqueda mira ese servicio.
- **Varias cuentas de AWS.** Está hecha para una. Solo compara nombres, así que si en otra cuenta hay un usuario que se llama igual que uno de tus administradores, lo toma por el administrador.
- **Lo que pasa después de parar los registros.** Detecta que los han parado. Lo que viene después hay que buscarlo en AWS, y la guía dice cómo.
- **No desactiva nada por su cuenta.** Escribe las órdenes, y una persona decide si las ejecuta, porque desactivar la clave que no es deja la web parada.

Si tienes una cuenta de AWS y nada que la vigile, empieza por GuardDuty, que es de Amazon y se enciende con unos clics. También [junta varias señales de una misma clave robada](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html). Esta app tiene en cuenta para qué es cada una de tus claves, y te da la lista de claves, contraseñas, sesiones y roles que han salido de la robada, con la orden que hay que ejecutar para cada uno. Y si un programa está dentro de AWS o en GitHub Actions, puede usar un rol en vez de una clave.

Hay colecciones de reglas más grandes para esto, de [Splunk](https://github.com/splunk/security_content), [Elastic](https://github.com/elastic/detection-rules), [Sigma](https://github.com/SigmaHQ/sigma), [Panther](https://github.com/panther-labs/panther-analysis) y [Datadog](https://docs.datadoghq.com/security/default_rules/). Cubren muchos ataques, y esto solo cubre uno.

## Quién lo ha hecho

[Fernando Irún](https://github.com/fernandoirun). Hice siete meses de prácticas en seguridad en la nube, y construyo agentes y automatizaciones para empresas pequeñas en [Legium](https://legium.studio). Nada de aquí sale de esas prácticas: todo es de documentación pública y de informes publicados.

Está escrito con Claude Code. Yo decido qué tiene que hacer, y las pruebas comprueban que lo hace.

Licencia MIT. Los iconos de los dibujos son de [Lucide](https://lucide.dev) (licencia ISC). Splunk es una marca registrada de Splunk LLC. Este proyecto es independiente y no está respaldado por Splunk ni por AWS.
