# Laboratorio: fuerza bruta SSH, detección y hardening

> Práctica demostrable en entorno aislado. No es experiencia laboral.

## Resumen

| | Baseline | Con mitigación |
|---|---|---|
| fail2ban | Inactivo | Activo (`maxretry = 3`) |
| Hydra | Encontró la contraseña en ~5 s (`-t 4`) | No encontró la contraseña (`-t 1`) |
| IP atacante | Sin bloqueo | Baneada en nftables |

## Objetivo

Comprobar si un servidor SSH local con configuración por defecto permite detectar y mitigar intentos de fuerza bruta por contraseña contra una cuenta de prueba, sin afectar el acceso legítimo.

## Hipótesis

Con contraseña débil y sin fail2ban activo, un ataque de diccionario contra SSH tiene éxito y deja rastro en logs, pero no es bloqueado. Con hardening de sshd + fail2ban (backend systemd), el ataque falla y el acceso legítimo por clave sigue funcionando.

## Entorno

| Componente | Detalle |
|---|---|
| Víctima | Ubuntu 26.04.1 LTS, `192.168.170.128` (ens33) |
| Atacante | Kali Linux, `192.168.170.129` (eth0) |
| Red | VMware VMnet1 (solo host) + adaptador secundario NAT solo para instalación |
| OpenSSH | 10.2p1 Ubuntu-2ubuntu3.8 |
| fail2ban | 1.1.0-9 |
| Usuario administrador | `labadmin` |
| Usuario víctima | `soclab` (contraseña débil intencional: `LabPass123!`) |

## Prueba 1: Baseline

```bash
hydra -l soclab -P ~/passwords.txt -t 4 -f ssh://192.168.170.128
```

Resultado:

- Hydra encontró la contraseña `LabPass123!` en ~5 segundos.
- `journalctl` registró 8 eventos `Failed password` y luego 1 `Accepted password`, todos desde `192.168.170.129`.
- fail2ban estaba inactivo, por lo que no hubo bloqueo.

Evidencia: [`evidencia/evidencia_baseline.txt`](evidencia/evidencia_baseline.txt)

![Hydra encuentra la contraseña de soclab en el baseline](evidencia/screenshots/01-baseline-hydra.png)

![journalctl con 8 Failed password y 1 Accepted password, con fail2ban inactivo](evidencia/screenshots/02-baseline-journalctl.png)

## Detección

- **En logs:** múltiples `Failed password` desde una misma IP en pocos segundos. Un `Accepted password` desde esa misma IP a continuación es un indicador de posible compromiso de la cuenta.
- **En red:** el patrón esperable son múltiples conexiones TCP cortas al puerto 22 desde una IP. El contenido va cifrado, por lo que solo se analizan handshake, banners y metadatos.
- **Particularidad de OpenSSH 10.2:** los eventos de autenticación aparecen bajo el proceso `sshd-session`, por lo que el `journalmatch` de fail2ban debe contemplarlo.
- **MITRE ATT&CK:** [T1110.001 (Password Guessing)](https://attack.mitre.org/techniques/T1110/001/).

## Mitigación

### 1. Hardening de sshd

`/etc/ssh/sshd_config.d/99-soclab.conf` ([ver archivo](configs/99-soclab.conf))

```text
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 20
```

### 2. fail2ban

`/etc/fail2ban/jail.local` ([ver archivo](configs/jail.local))

```ini
[sshd]
enabled = true
port = 22
maxretry = 3
findtime = 300
bantime = 600
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
```

### 3. Verificación del bloqueo en nftables

```text
table inet f2b-table {
    set addr-set-sshd {
        type ipv4_addr
        elements = { 192.168.170.129 }
    }

    chain f2b-chain {
        type filter hook input priority filter - 1; policy accept;
        tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable
    }
}
```

![IP atacante baneada en fail2ban, regla reject en nftables y desbaneo manual](evidencia/screenshots/03-ban-nftables.png)

## Prueba 2: Re-test con mitigación

```bash
hydra -l soclab -P ~/passwords.txt -t 1 -f ssh://192.168.170.128
```

Esta prueba se corrió con `-t 1` y el baseline con `-t 4`, por lo que los tiempos y la cantidad de intentos no son directamente comparables.

Resultado:

- Hydra no encontró la contraseña y tuvo errores de conexión tras el ban.
- `fail2ban-client status sshd` mostró 13 fallos, la IP `192.168.170.129` baneada y un contador de 2 bans totales.
- Desde Kali, `nc -vz 192.168.170.128 22` devolvió `Connection refused`, coherente con la regla `reject`.

Evidencia: [`evidencia/evidencia_hardened.txt`](evidencia/evidencia_hardened.txt) y [`capturas/ssh_hardened.pcap`](capturas/ssh_hardened.pcap)

![Hydra falla, nc devuelve Connection refused y luego funciona el acceso con labkey](evidencia/screenshots/04-retest-nc-acceso.png)

## Acceso legítimo

Luego del re-test se quitó el ban y se probó el acceso por clave:

```bash
# En la víctima
sudo fail2ban-client set sshd unbanip 192.168.170.129

# Desde Kali
ssh -i ~/.ssh/labkey soclab@192.168.170.128 'whoami'
# soclab
```

Salida: [`evidencia/legit_access.txt`](evidencia/legit_access.txt)

## Límites

- No se probó bypass de autenticación por clave ni vulnerabilidades de OpenSSH.
- fail2ban no mitiga adecuadamente ataques distribuidos, lentos (low-and-slow) ni con IPs rotativas.
- La autenticación por contraseña quedó habilitada: fail2ban reduce los intentos posibles, pero no elimina el riesgo de una contraseña débil.
- Solo se evaluó el servicio SSH, no el resto del sistema.
- Resultados válidos únicamente para este entorno, versiones y configuración.

## Próximos pasos

- Deshabilitar la autenticación por contraseña (`PasswordAuthentication no`) y repetir el ataque.
- Repetir el re-test con `-t 4` para compararlo con el baseline en igualdad de condiciones.

## Cómo reproducir

> Ejecutar únicamente en un entorno propio y aislado.

1. Levantar dos VMs (Ubuntu y Kali) en una red host-only. Ajustar las IPs de los comandos.
2. En la víctima, instalar dependencias y crear el usuario de prueba:
   ```bash
   sudo apt install openssh-server fail2ban tcpdump
   sudo adduser soclab
   sudo systemctl stop fail2ban
   ```
3. En Kali, crear la clave y copiarla a la víctima:
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/labkey
   ssh-copy-id -i ~/.ssh/labkey.pub soclab@192.168.170.128
   ```
4. En Kali, crear un diccionario de prueba que incluya la contraseña débil:
   ```bash
   printf '%s\n' 123456 password qwerty letmein admin123 welcome soclab test123 'LabPass123!' > ~/passwords.txt
   ```
5. Correr la Prueba 1 y guardar los logs:
   ```bash
   journalctl -u ssh | grep -E "Failed password|Accepted password"
   ```
6. Copiar los dos archivos de `configs/` a sus rutas y reiniciar:
   ```bash
   sudo cp configs/99-soclab.conf /etc/ssh/sshd_config.d/
   sudo cp configs/jail.local /etc/fail2ban/
   sudo sshd -t && sudo systemctl restart ssh
   sudo systemctl enable fail2ban && sudo systemctl restart fail2ban
   ```
7. Correr la Prueba 2 y verificar el ban:
   ```bash
   sudo fail2ban-client status sshd
   sudo nft list table inet f2b-table
   ```
8. Quitar el ban y confirmar el acceso legítimo por clave.

## Estructura del repo

```text
.
├── README.md
├── capturas/
│   └── ssh_hardened.pcap
├── configs/
│   ├── 99-soclab.conf
│   └── jail.local
└── evidencia/
    ├── screenshots/
    ├── evidencia_baseline.txt
    ├── evidencia_hardened.txt
    └── legit_access.txt
```
