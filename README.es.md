**[Read in English](README.md)**

# stolen-aws-keys

[![ci](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml/badge.svg)](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml)

Si te roban una clave de AWS y la desactivas, el ladrón puede seguir dentro, porque le ha dado tiempo a crear otro usuario o a pedir una sesión de 36 horas y eso funciona sin la clave. Esta app de Splunk Enterprise detecta el robo, sigue los usuarios, claves y sesiones que han salido de la robada y te da las órdenes para desactivarlos.

Está probada con robos inventados y con uno que preparó Splunk para una competición, pero nunca ha vigilado una cuenta de AWS real.

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/family-es-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/family-es-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/family-es-light-mobile.png">
  <img src="docs/images/family-es-light.png" alt="De la clave robada de las fotos salen una sesión de 36 horas y un administrador nuevo, support-aws, con su clave y su contraseña, y todo acaba en un solo caso.">
</picture>

## El robo del ejemplo

Lumen Electrical es una empresa inventada. Su web guarda las fotos de los clientes en AWS con una clave que nadie limitó y que también sirve para crear usuarios, y alguien publica una imagen de Docker con ella dentro.

| Minuto | Qué pasa |
|---|---|
| 0 | Un programa que busca claves la prueba y funciona |
| 5 | Pide una sesión de 36 horas (`GetFederationToken`) |
| 6 | Crea `support-aws`, un administrador con clave y contraseña |
| 14 | Intenta parar los registros (`StopLogging`), pero una regla de la organización no le deja |
| 19 | Intenta arrancar servidores grandes en Sídney y São Paulo |
| 22 | Usa un modelo de IA que paga la empresa (`Converse`) |
| 29 | Quien está de guardia desactiva la clave robada y nada más |
| 38 | La sesión y el usuario nuevo siguen funcionando |

El orden y los minutos me los he inventado, pero los pasos salen de informes publicados de robos de verdad, como estos de [Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/) y [Sysdig](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes).

Para ese minuto 38 está el informe **What to switch off**, que aquí da estas cuatro órdenes:

```text
aws iam update-access-key --user-name web-photos --access-key-id AKIAWEBPHOTOSEXAMPLE --status Inactive
aws iam put-user-policy --user-name web-photos --policy-name RevokeOldSessions --policy-document file://revoke-before-now.json
aws iam update-access-key --user-name support-aws --access-key-id AKIATHIEFMADEEXAMPLE --status Inactive
aws iam attach-user-policy --user-name support-aws --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
```

La segunda corta las sesiones que se pidieron con la clave robada. El JSON que necesita y el orden están en [la guía de guardia](docs/runbook.es.md), y las cuatro solo las he comprobado con la referencia de la AWS CLI.

Así empieza el caso en Splunk, y en amarillo están las llamadas desde una dirección que no está apuntada para esa clave:

![Tabla de Splunk con las primeras llamadas del caso por orden, desde las del servidor de la web hasta el StopLogging de support-aws, que dice AccessDenied.](docs/images/everything-it-did.png)

## Cómo funciona

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-es-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-es-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/flow-es-light-mobile.png">
  <img src="docs/images/flow-es-light.png" alt="CloudTrail y el registro de claves llegan a siete búsquedas, cada una deja una línea con un peso y un caso por robo suena cuando los pesos suman dos.">
</picture>

Primero apuntas para qué es cada clave en [un CSV](app/lookups/key_register.csv). Con cientos de claves yo no lo haría así:

```csv
access_key_id,iam_user,job,services,fixed_place
AKIAWEBPHOTOSEXAMPLE,web-photos,The website saves customers' photos,s3,yes
AKIASPAREKEYSEXAMPLE,old-invoices,decoy,,no
```

La de las fotos solo se usa desde el servidor de la web, que también se apunta, y desde otra dirección suena a la primera. Así no hay que pasar semanas aprendiendo qué es lo normal. La otra es un señuelo que no usa ningún programa.

Cada cinco minutos se lanzan siete búsquedas y cada una deja una línea con un peso de 1 o 2. Cuando las señales distintas de un robo suman dos suena [un solo aviso](alerts/one-case-per-theft), porque el robo de arriba hace saltar cinco y serían cinco mensajes para lo mismo. Con una señal fuerte basta. Una débil necesita otra distinta.

| Búsqueda | Qué detecta |
|---|---|
| [Fuera de su trabajo](signals/outside-its-job) | El señuelo, una clave que nadie apuntó, o una usada desde otro sitio o para otra cosa |
| [La han encontrado otros](signals/found-by-others) | AWS o GitHub han encontrado la clave |
| [Han tocado los registros](signals/logs-off) | CloudTrail o GuardDuty parado, borrado o cambiado |
| [Mirando por ahí](signals/looking-around) | Muchas preguntas o rechazos distintos en una hora |
| [Una entrada nueva](signals/new-way-in) | Alguien que no es administrador crea usuarios, claves o roles, o pide una sesión |
| [Algo que nunca usamos](signals/never-used-here) | Un cambio en un servicio o una región donde la empresa no tiene nada |
| [Todavía no ha terminado](signals/not-over-yet) | Algo que salió de la clave funciona después de desactivarla |

Según mis cuentas, el primer aviso debería llegar unos diez minutos después de la primera llamada del ladrón. Luego se calla cuatro horas para las mismas señales de la misma clave. Antes eran siete días, y si sonaba el lunes por error, el jueves te podían robar y no decía nada. También hay [otro aviso](alerts/logs-went-quiet) para cuando el último registro tiene más de una hora.

### Las claves que salen de otras

Cuando una clave crea otra, CloudTrail apunta las dos. En [`family`](family) se guarda cuál salió de cuál y el aviso sube por esa lista hasta la robada, y por eso lo que hace `support-aws` en Sídney sale en el caso de la clave de las fotos. En el robo que preparó Splunk, que es de 2018, la clave filtrada solo hizo 9 de las 646 llamadas y las demás son de la sesión que pidieron con ella.

Esta búsqueda tuvo un fallo que las pruebas no vieron. Cuando una llamada sale bien, el complemento de Splunk para AWS escribe `success` en el campo del error, la búsqueda se creía que era un error y con registros de verdad la lista habría salido vacía.

## Lo que no ve

Si el ladrón solo copia o borra las fotos no suena nada, porque CloudTrail no lo apunta si no lo pagas aparte. Un robo desde el propio servidor de la web parece normal, y uno con una clave sin sitio fijo, como la de GitHub Actions, también si solo hace lo de siempre. Con una sesión robada sin su clave, por ejemplo del navegador, nota mucho menos.

Es para una sola cuenta de AWS y no mira IAM Identity Center ni el bucket donde CloudTrail deja los archivos. Un usuario creado con CloudFormation, o desde un servidor con un rol que ya tenías, abre un caso aparte.

Tampoco desactiva nada por su cuenta, las órdenes las tiene que lanzar alguien, porque si te equivocas de clave paras la web.

Si hoy no tienes nada vigilando la cuenta yo empezaría por GuardDuty, que se enciende con unos clics y también [junta varias señales de una clave robada](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html).

## Usarlo

Para probarlo sin AWS hacen falta Ubuntu en Intel o AMD, Docker, Python 3.11 o más nuevo y pipx. **`start.sh` acepta en tu nombre la licencia de Splunk y sus [condiciones generales](https://www.splunk.com/en_us/legal/splunk-general-terms.html).**

```bash
git clone https://github.com/fernandoirun/stolen-aws-keys
cd stolen-aws-keys
export SPLUNK_PASSWORD='una-que-te-inventes'
./tests/start.sh
pipx run --spec pytest pytest tests/test_theft.py
```

Tarda unos veinte minutos y el caso queda en `http://localhost:8000`, en la app Key Watch, con el usuario `admin`.

Para instalarlo en tu Splunk, que tiene que ser Enterprise, ya le tiene que llegar CloudTrail. Antes de nada sube [este límite](tests/lab/default/limits.conf), porque de fábrica solo lee los campos de los primeros 5.000 caracteres de cada evento y no avisa.

1. En [`macros.conf`](app/default/macros.conf) cambia dónde está CloudTrail, quién administra los usuarios (también quien esté de guardia) y cuánto puede durar un silencio.
2. En [`app/lookups`](app/lookups) rellena `key_register.csv` con tus claves, `key_places.csv` con los sitios desde donde se usan y `what_we_use.csv` con tus servicios y regiones. Si una clave va a usar un servicio nuevo, apúntalo antes en el primero y en el tercero.
3. Crea el índice `key_watch`, instala la carpeta `app` con el nombre `key_watch` y elige a dónde van los avisos **One case per theft** y **The logs went quiet**. Si la reinstalas, conserva el `lookups/key_family.csv` del servidor.

## Pruebas

Con cada cambio la CI arranca un Splunk Enterprise 10.4.6 limpio y pasa [161 casos inventados](tests/test_searches.py), de robos y de días normales, y [una pasada entera](tests/test_theft.py) con dos robos a la vez. Además [estropea las búsquedas a propósito](tests/spoil.py), con 169 errores de uno en uno, y cada vez tiene que fallar alguna prueba.

Del [robo de 2018](tests/test_bots.py) sale un solo caso, el de la clave filtrada, aunque antes tuve que apuntar la clave con la que el propio Splunk lee la cuenta, que salía como otro.

No sé cada cuánto se equivocaría «mirando por ahí» en una empresa real. En [18.298 eventos](tests/outside.json) de las cuentas de prueba de Splunk señaló dos escáneres de seguridad y también a un administrador que montaba un laboratorio con Terraform.

## Quién lo ha hecho

[Fernando Irún](https://github.com/fernandoirun). Hice siete meses de prácticas entre seguridad en la nube y el SOC, y nada de esto sale de allí. Ahora construyo agentes y automatizaciones para empresas pequeñas en [Legium](https://legium.studio).

Licencia MIT. Los iconos son de [Lucide](https://lucide.dev) (licencia ISC). Splunk es una marca registrada de Splunk LLC, y ni Splunk ni AWS respaldan esto.
