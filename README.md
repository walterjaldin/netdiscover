# NetDiscover 🌐

Descubrimiento **completo** de dispositivos en tu red local. Detecta celulares, PCs, routers, tablets y cualquier dispositivo conectado.

> **Advertencia:** Escanea únicamente redes de tu propiedad o con autorización explícita.

## Características

- 📱 **Detecta todo tipo de dispositivos** — Celulares, PCs, laptops, routers, tablets, IoT
- 🏭 **Identifica fabricante** — Huawei, Cisco, Apple, TP-Link, y +150 fabricantes vía OUI
- 🤖 **Clasifica dispositivos** — Router, iPhone, Android, PC, Mac, etc.
- ⚡ **Múltiples métodos** — ARP scan (scapy), ping + ARP, o solo tabla ARP
- 🧵 **Escaneo concurrente** — Descubre toda tu red /24 en segundos
- 🔌 **Detección de servicios** — HTTP, HTTPS, SSH, FTP, etc. (modo `--deep`)
- 📡 **Nombres vía mDNS** — Descubre nombres Bonjour/mDNS de Apple y otros

## Instalación

```bash
git clone https://github.com/walterjaldin/netdiscover.git
cd netdiscover
chmod +x netdiscover.py
```

Sin dependencias (usa librería estándar de Python 3).

Para modo ARP con scapy (más rápido y completo):

```bash
pip3 install scapy
```

## Uso

### Escaneo completo (ping + ARP)

```bash
python3 netdiscover.py
```

### Solo lectura de tabla ARP (instantáneo)

```bash
python3 netdiscover.py --arponly
```

### Escaneo con detección de servicios

```bash
python3 netdiscover.py --deep
```

### Red específica

```bash
python3 netdiscover.py -n 192.168.1.0/24
```

### Escaneo rápido (sin mDNS)

```bash
python3 netdiscover.py --quick
```

### Usando scapy (ARP directo, más preciso)

```bash
python3 netdiscover.py --deep
```

## Opciones

| Argumento | Descripción | Default |
|-----------|-------------|---------|
| `-n, --network` | Red a escanear (ej: `192.168.1.0/24`) | Auto-detección |
| `--timeout` | Timeout por host/puerto en segundos | `1.0` |
| `--workers` | Hilos paralelos | `150` |
| `--arponly` | Solo leer tabla ARP (sin ping) | off |
| `--quick` | Escaneo rápido (sin mDNS ni servicios) | off |
| `--deep` | Detecta servicios en puertos comunes | off |
| `-v, --verbose` | Modo verbose | off |

## Ejemplo de salida

```
  > Dispositivos encontrados: 7

  IP               MAC                  Fabricante   Tipo            Hostname
  ---------------- -------------------- ------------ --------------- ------------------------------
  192.168.1.1      b8:05:ab:e5:ca:2b    Huawei       Router/Switch   -
  192.168.1.3      b8:52:e0:f0:0e:6d    Huawei       Router/Switch   -
  192.168.1.4      e6:79:02:1b:ea:01    Desconocido  Phone/Tablet    -
  192.168.1.6      da:4b:44:dd:39:54    Desconocido  Phone/Tablet    -
  192.168.1.7      2a:5c:41:64:0a:83    Desconocido  Phone/Tablet    -
  192.168.1.9      8a:b9:e4:f9:06:ce    Desconocido  Phone/Tablet    -
```

Con `--deep`:

```
  IP               MAC                  ...  Servicios
  ---------------- -------------------- ...  --------------------
  192.168.1.1      b8:05:ab:e5:ca:2b   ...  HTTP, HTTPS
  192.168.1.3      b8:52:e0:f0:0e:6d   ...  HTTPS
```

## Cómo funciona

1. **ARP Scan** (con scapy si está instalado) — Envía solicitudes ARP a todas las IPs de la red
2. **Ping + ARP** (fallback) — Ping concurrente + lectura de tabla ARP del sistema
3. **Clasificación** — Analiza MAC (OUI) + hostname para determinar tipo de dispositivo
4. **mDNS** — Descubre nombres Bonjour usando `dns-sd` de macOS
5. **Servicios** (opcional) — Sonda puertos comunes (80, 443, 22, etc.)

## Licencia

[MIT](LICENSE)
