# Pulso TCP 1.1.1

Copia un archivo real entre dos hosts Linux. El cliente envía el archivo por un flujo TCP o divide el archivo en rangos contiguos y los envía por conexiones paralelas al mismo puerto de destino. El receptor verifica el SHA-256 y sincroniza el archivo a disco antes de publicar la copia.

**Diseñada y construida por Cristian Maureira.** El crédito aparece bajo la marca en el panel en vivo y en los informes HTML nuevos.

## Ayuda desde la terminal

```bash
python3 pulso_tcp.py -help
python3 pulso_tcp.py generar -help
python3 pulso_tcp.py servidor -help
python3 pulso_tcp.py cliente -help
python3 pulso_tcp.py comparar -help
```

La ayuda general muestra el flujo completo. Cada subcomando incluye sus propios parámetros y ejemplos. `-h` y `--help` también funcionan.

## Preparación

- Linux con Python 3.10 o posterior en ambos extremos. Descomprime el paquete y conserva juntos sus archivos.
- Permite `5501/TCP` del datacenter hacia Azure en las políticas y el NSG correspondientes, o elige el mismo `--puerto` en el cliente y el servidor.
- Genera la clave una vez en una carpeta de trabajo donde aún no exista `pulso.clave` y coloca una copia idéntica en ambos equipos usando el canal seguro del laboratorio.

```bash
(umask 077; set -C; openssl rand -hex 32 > pulso.clave)
```

La clave autentica ambos extremos con HMAC. Pulso TCP envía el archivo sin cifrar por la red privada del laboratorio. Usa un respaldo autorizado o un archivo de prueba.

## Elegir o crear el archivo una vez

El argumento `archivo` de `cliente` apunta a un archivo que ya existe. Si tienes el respaldo real, usa su ruta en ambas corridas. El nombre de destino en Azure puede ser distinto en cada una.

Si necesitas datos de prueba, ejecuta **uno** de estos comandos en el datacenter y reutiliza el resultado. Cada archivo generado contiene bytes aleatorios escritos a disco. Los sufijos `M`, `G` y `T` son binarios y equivalen a MiB, GiB y TiB.

```bash
python3 pulso_tcp.py generar ./pulso-1g.bin --tamano 1G
python3 pulso_tcp.py generar ./pulso-1t.bin --tamano 1T
python3 pulso_tcp.py generar ./pulso-2t.bin --tamano 2T
```

El generador comprueba el espacio libre, muestra avance y rechaza una ruta existente. La carpeta de destino debe existir y admitir enlaces duros. El tamaño de `2T` es **2.199.023.255.552 bytes**, por lo que un disco comercial de 2 TB tiene menos capacidad que la requerida. Si conservas las dos copias A/B de un archivo de 2 TiB, reserva al menos 4 TiB libres en Azure y espacio adicional para el sistema de archivos. Usa `--max-gib 2048` en el receptor para permitir esa prueba.

Para ver suficientes muestras de CPU a intervalos de un segundo, un archivo de **64 GiB** da unos 55 s a 10 Gb/s, o 34 s a 16 Gb/s en un trayecto capaz de sostener esa tasa. Puedes generarlo con `python3 pulso_tcp.py generar ./pulso-64g.bin --tamano 64G`.

## Comparar el mismo respaldo con 1 y 8 flujos

**Azure**

```bash
python3 pulso_tcp.py servidor --destino /mnt/respaldos-prueba \
  --escuchar IP_LOCAL_AZURE --puerto 5501 --clave-archivo ./pulso.clave
```

**Datacenter**

```bash
AZURE=IP_PRIVADA_AZURE
ARCHIVO=/ruta/al/respaldo.tar
CORRIDA=$(date -u +%Y%m%dT%H%M%SZ)

python3 pulso_tcp.py cliente "$AZURE" "$ARCHIVO" \
  --puerto 5501 --clave-archivo ./pulso.clave --flujos 1 --esperar 15 \
  --nombre "respaldo-${CORRIDA}-1f.tar" --informe "${CORRIDA}-1f.html"

python3 pulso_tcp.py cliente "$AZURE" "$ARCHIVO" \
  --puerto 5501 --clave-archivo ./pulso.clave --flujos 8 --esperar 15 \
  --nombre "respaldo-${CORRIDA}-8f.tar" --informe "${CORRIDA}-8f.html"

python3 pulso_tcp.py comparar "${CORRIDA}-1f.html" "${CORRIDA}-8f.html"
```

El comparador exige copias verificadas con el mismo tamaño y SHA-256. Muestra throughput medio, tiempo de copia, tiempo de verificación y la relación entre ambas velocidades. Si vuelves a medir, alterna el orden (1, 8, 8, 1) y usa nombres nuevos. Registra los cambios de interfaz o política, y observa el disco y la CPU de los extremos durante las corridas. La caché y la escritura del receptor pueden cambiar el resultado.

Las primeras líneas del cliente muestran el origen y puerto local de cada conexión, más el comienzo y fin de la copia en UTC. El detalle por conexión del HTML conserva las tuplas y la ventana en UTC para cruzarlas con FortiGate. El panel en vivo sirve en loopback. Para verlo por SSH, añade `--panel 8765 --esperar 15 --mantener-panel` en la corrida que quieras observar, crea un túnel con `ssh -N -L 8765:127.0.0.1:8765 usuario@SERVIDOR_DATACENTER` y abre `http://127.0.0.1:8765/`. Pulsa Ctrl+C después de guardar el informe para recuperar la terminal.

## Medir sesiones y CPU en el FG-91G

El FG-91G es un equipo físico con SoC5/SP5 y **NP7Lite**. Verifica qué interfaces usa el flujo y su velocidad negociada. Un único enlace de salida de 10 GbE tiene un techo físico de 10 Gb/s antes de sobrecarga. Si la referencia de 16 Gb/s corresponde a otro banco o a más de un enlace, regístralo al comparar. Los pares SFP+1/WAN1 y SFP+2/WAN2 son de medio compartido. [Arquitectura del FG-90G y FG-91G](https://docs.fortinet.com/document/fortigate/7.4.8/hardware-acceleration/403368/fortigate-90g-and-91g-fast-path-architecture)

1. **Antes de copiar.** Guarda la línea `Version` de `get system status` para confirmar el build reportado de FortiOS 8.0.3. Identifica la política, el VDOM y las interfaces de entrada y salida. Para comprobar velocidad y contadores ejecuta `diagnose hardware deviceinfo nic NOMBRE_INTERFAZ` en los puertos físicos de interés. Si hay LAG, conserva el nombre y la velocidad de sus miembros. [Referencia CLI de hardware FortiOS 8.0](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/473204947/diagnose-hardware)
2. **Consola A, CPU.** En el contexto con acceso a diagnóstico del equipo ejecuta `diagnose sys mpstat 1`. Registra al menos 10 segundos en reposo, toda la transferencia y 10 segundos después. Detén la visualización con Ctrl+C. Conserva las columnas por núcleo y sus cambios de `softirq`, `irq`, `system` e `idle`. `get system performance status` permite una segunda lectura. Opcionalmente toma `diagnose hardware sysinfo interrupts` antes y después y compara las diferencias de las filas asociadas a las interfaces. Estos contadores son agregados. [Comandos de diagnóstico FortiOS 8.0](https://docs.fortinet.com/document/fortigate/8.0.0/cli-troubleshooting-cheat-sheet/420966/cli-troubleshooting-cheat-sheet) · [SoftIRQ por núcleo](https://community.fortinet.com/fortigate-3/troubleshooting-tip-troubleshooting-high-softirq-cpu-utilization-on-specific-cores-223475)
3. **Consola B, sesiones.** En el VDOM por el que pasa el tráfico ejecuta este bloque IPv4. Sustituye las IP por las de la tupla original que observa el FortiGate. Si hay NAT, contrasta las líneas `hook` y, al filtrar por origen ya traducido, usa `nsrc` y `nport` según corresponda. Toma dos lecturas de `list` en plena copia, separadas unos segundos.

```text
diagnose sys session filter clear
diagnose sys session filter proto 6
diagnose sys session filter src IP_DATACENTER
diagnose sys session filter dst IP_AZURE
diagnose sys session filter dport 5501
diagnose sys session list
```

Al terminar, limpia **el filtro** con `diagnose sys session filter clear`. En cada lectura conserva las tuplas, `policy_id`, `dev`, los bytes del sentido original y los indicadores `npu info`, `npu_state` y `no_ofld_reason` u `ofld_fail_reason` cuando estén presentes. Identifica 1 y 8 sesiones por los puertos del informe. Si la política crea sesiones auxiliares, conserva las ocho tuplas TCP originales para el conteo. Valida las tuplas contra las de esta corrida. El aumento de bytes, cuando el contador se actualice en las muestras, también confirma actividad. [Tabla de sesiones, filtros y NAT](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/562859/using-a-session-table) · [Campos de offload](https://docs.fortinet.com/document/fortigate/8.0.0/hardware-acceleration/734139/diagnose-sys-session-list-and-no-ofld-reason-field-np7-session-information)

Como comprobación adicional en el FG-91G, toma `diagnose npu np7lite sse-stats 0` antes y durante la copia. Compara el cambio en las búsquedas exitosas (`srhsucc`) con la línea base y con el offload de las sesiones filtradas. El SSE agrega todo el tráfico del chip. [Contadores SSE del NP7Lite](https://community.fortinet.com/fortigate-3/technical-tip-np7lite-offloading-issue-detection-on-fortigate-g-series-209869)

### Interpretación

| Hallazgo durante la copia | Qué puedes concluir |
| --- | --- |
| Un flujo sin offload y un núcleo concentra el aumento de `softirq`; ocho flujos en software elevan varios núcleos | Evidencia de reparto de la carga de forwarding en software durante esa ventana, si la línea base y el resto del tráfico son comparables. |
| `npu info` muestra offload para el sentido de datos | Parte del forwarding puede ir al NP7Lite. Una CPU tranquila es compatible con esa descarga. Revisa ambos sentidos y contrasta con el crecimiento de bytes. |
| Ocho flujos y solo un núcleo sube, o cambia la política o la interfaz entre corridas | La corrida requiere correlacionar offload, interfaces, túnel si lo hay, colas y tráfico de fondo antes de atribuir la diferencia a la CPU. |

`mpstat` mide carga por CPU y la tabla de sesiones identifica las conexiones. Para confirmar una relación exacta **tupla TCP → núcleo** en este modelo y build hace falta instrumentación que registre ambos en la misma observación. Si la tabla no expone ese dato y necesitas esa prueba, pide a Fortinet TAC la instrumentación soportada para el build. El procedimiento anterior recoge evidencia sin cambiar la política ni el offload.

Registra por corrida **SHA-256, throughput medio y duración, núcleos con mayor incremento, política e interfaces, sesiones observadas y offload por dirección**. Para revisar los resultados, comparte los dos HTML y las salidas de ambas consolas con las IP y el número de serie anonimizados de forma consistente.

## Referencia de comandos y parámetros

### General

| Parámetro | Descripción |
| --- | --- |
| `-help`, `-h`, `--help` | Muestra la ayuda general o la del subcomando si se escribe después de él. |
| `--version` | Muestra la versión de Pulso TCP. Se escribe antes de seleccionar un subcomando. |
| `servidor` | Levanta el receptor TCP y guarda una copia verificada por transferencia. |
| `cliente` | Lee un archivo de origen existente, lo envía y genera el informe HTML. |
| `generar` | Crea localmente un archivo de prueba con datos aleatorios. |
| `comparar` | Compara dos informes HTML locales del mismo archivo verificado. |

### Comunes a `servidor` y `cliente`

| Parámetro | Descripción y valor predeterminado |
| --- | --- |
| `--puerto PUERTO` | Puerto TCP de datos, de 1 a 65535. Predeterminado `5501`. Usa el mismo en ambos extremos. |
| `--clave-archivo RUTA` | Lee de ese archivo la **clave compartida** que autentica al emisor y al receptor. Es el archivo pequeño `pulso.clave`. La clave admite entre 16 y 4096 bytes útiles. Si omites la opción, se lee la variable `PULSO_CLAVE`. |
| `--timeout SEGUNDOS` | Inactividad permitida del socket durante la copia. Predeterminado `60`. Rango de 2 a 3600 s. La conexión y el intercambio inicial tienen un máximo de 15 s o este valor, el que sea menor. |
| `--timeout-verificacion SEGUNDOS` | Espera de las confirmaciones del intercambio SHA-256. Predeterminado `1800` s. Rango de 2 a 86400 s. Para respaldos grandes o discos lentos, considera `7200` en ambos extremos. |

### Solo `servidor`

| Parámetro | Descripción y valor predeterminado |
| --- | --- |
| `--destino CARPETA` | Obligatorio. Carpeta de escritura en el receptor. Se crea si falta y debe admitir enlaces duros dentro del mismo sistema de archivos. |
| `--escuchar IP` | IP local del receptor. Predeterminado `0.0.0.0`. Usa una IP concreta para limitar interfaces, o `::` para IPv6 y, donde esté disponible, IPv4 mapeado. |
| `--max-gib GIB` | Tamaño máximo aceptado por archivo en GiB. Predeterminado `1024` (1 TiB). Usa `2048` para un archivo de 2 TiB. |

### Solo `cliente`

| Parámetro | Descripción y valor predeterminado |
| --- | --- |
| `host` | Obligatorio. IPv4, IPv6 o nombre DNS del receptor en Azure. |
| `archivo` | Obligatorio. Ruta local del respaldo existente. Será el mismo archivo de entrada en las dos corridas. |
| `--flujos N` | Conexiones TCP paralelas, de 1 a 64. Predeterminado `1`. Para la segunda corrida usa `8`. |
| `--nombre ARCHIVO` | Nombre simple en Azure. Predeterminado: el nombre base del archivo de origen. El receptor rechaza un nombre existente. |
| `--origen IP` | IP local que se usa para abrir las conexiones. Al omitirla, Linux elige la IP según la ruta. |
| `--intervalo SEGUNDOS` | Muestreo nominal para terminal y gráficas, de 0,1 a 60 s. Predeterminado `0.5`. En la CLI usa punto decimal. |
| `--panel PUERTO` | Puerto HTTP local del panel. `0` es el predeterminado y elige un puerto libre. Es distinto del puerto TCP de datos. |
| `--sin-panel` | Deshabilita el servidor HTTP local y conserva el progreso en terminal y el HTML final. |
| `--mantener-panel` | Mantiene abierto el panel después de escribir el informe hasta Ctrl+C. Requiere tener el panel habilitado. |
| `--esperar SEGUNDOS` | Pausa antes de abrir las conexiones de datos para preparar el monitoreo. Predeterminado `0`, máximo 600 s. |
| `--informe RUTA.html` | Archivo HTML a generar. Si se omite, se crea un nombre único en el directorio actual. Una ruta existente se rechaza. |

### Solo `generar` y `comparar`

| Parámetro | Descripción |
| --- | --- |
| `generar archivo` | Ruta obligatoria para el archivo nuevo. El directorio debe existir. |
| `generar --tamano TAMANO` | Obligatorio. Entero positivo con sufijo binario `M`, `G` o `T`. Se aceptan `MiB`, `GiB` y `TiB`. Ejemplos `1G`, `1T`, `2T` y `64G`. |
| `comparar base` | Ruta obligatoria al HTML de referencia. Para este laboratorio usa el informe de un flujo. |
| `comparar prueba` | Ruta obligatoria al segundo HTML. Para este laboratorio usa el informe de ocho flujos. |

## Métricas del panel y el informe

| Métrica | Qué mide |
| --- | --- |
| Throughput | Bytes útiles de archivo reconocidos por TCP por intervalo. El promedio global usa el volumen del archivo y el tiempo hasta la última confirmación de escritura del receptor. |
| RTT | Mediana del RTT suavizado que Linux informa para las conexiones de datos en el emisor. |
| Segmentos TCP/s | Segmentos con datos contabilizados por el kernel emisor por segundo. Una captura en la interfaz puede diferir según los offloads. |
| TTL | TTL IPv4 o Hop Limit IPv6 del establecimiento de cada conexión. La gráfica conserva esa observación y muestra el rango si difiere entre los flujos. |
| MTU de ruta | La menor PMTU conocida por Linux para los flujos emisores. El detalle incluye PMTU y MSS de cada flujo. |

El tiempo de copia incluye lectura del origen y escritura en la caché del sistema de archivos del destino. El tiempo de verificación incluye sincronizar a disco y calcular el SHA-256. El HTML lleva los datos embebidos y funciona sin conexión. Pasa el cursor o enfoca un gráfico y usa las flechas para inspeccionar una muestra.
