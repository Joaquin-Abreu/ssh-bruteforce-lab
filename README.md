# Laboratorio: fuerza bruta SSH, detección y hardening

> Práctica demostrable en entorno aislado. No es experiencia laboral.

## Objetivo
Comprobar si un servidor SSH local con configuración por defecto permite
detectar y mitigar intentos de fuerza bruta por contraseña contra una cuenta
de prueba, sin afectar el acceso legítimo.

## Hipótesis
Con contraseña débil y sin fail2ban activo, un ataque de diccionario contra
SSH tiene éxito y deja rastro en logs pero no es bloqueado. Con hardening de
sshd + fail2ban + backend systemd, el ataque falla y el acceso legítimo por
clave sigue funcionando.

## Entorno
- Víctima: Ubuntu 26.04.1 LTS, IP 192.168.170.128 (ens33, VMnet1 Solo host)
- Atacante: Kali Linux, IP 192.168.170.129 (eth0, VMnet1 Solo host)
- Red aislada: VMware VMnet1 (Solo host) + adaptador secundario NAT solo para instalación
- Usuario administrador: labadmin
- Usuario víctima: soclab (contraseña débil intencional: LabPass123!)
- OpenSSH 10.2p1 Ubuntu-2ubuntu3.8
- fail2ban 1.1.0-9

## Prueba 1 — Baseline
Comando:
  hydra -l soclab -P ~/passwords.txt -t 4 -f ssh://192.168.170.128

Resultado:
- Hydra encontró la contraseña: LabPass123! en ~5 segundos.
- Evidencia en logs (journalctl):
  8 líneas "Failed password for soclab from 192.168.170.129" y
  1 línea "Accepted password for soclab from 192.168.170.129".
- fail2ban estaba inactivo; no hubo bloqueo.
- Evidencia guardada en: evidencia/evidencia_baseline.txt
- Captura de red: capturas/ssh_baseline.pcap (handshake TCP, banner SSH,
  KEXINIT y paquetes cifrados; no expone credenciales por cifrado).

## Detección
- Patrón: múltiples "Failed password" desde una misma IP en corto tiempo.
- En OpenSSH 10.2 los eventos de sesión aparecen bajo el proceso `sshd-session`,
  por lo que el filtro de fail2ban debe contemplar:
  _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
- Señal de red: múltiples conexiones TCP cortas al puerto 22 desde una IP.
- Mapeo conceptual: MITRE ATT&CK T1110.001 (Password Guessing).

## Cambio aplicado
1. Hardening de sshd (/etc/ssh/sshd_config.d/99-soclab.conf):
   PermitRootLogin no
   MaxAuthTries 3
   LoginGraceTime 20
2. fail2ban (/etc/fail2ban/jail.local):
   [sshd]
   enabled = true
   port = 22
   maxretry = 3
   findtime = 300
   bantime = 600
   backend = systemd
   journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
3. Verificación de regla activa en nftables:
   set addr-set-sshd con 192.168.170.129
   cadena f2b-chain: tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable

## Prueba 2 — Re-test con mitigación
Comando:
  hydra -l soclab -P ~/passwords.txt -t 1 -f ssh://192.168.170.128

Resultado:
- Hydra falló: 0 valid password found, conexiones rechazadas tras el ban.
- fail2ban-client status sshd:
  Total failed: 13
  Currently banned: 1
  Banned IP list: 192.168.170.129
- Desde Kali: nc -vz 192.168.170.128 22 -> Connection refused (coherente con reject de nftables).
- Desbaneo: sudo fail2ban-client set sshd unbanip 192.168.170.129 -> OK.
- Acceso legítimo por clave: ssh -i ~/.ssh/labkey soclab@192.168.170.128 'whoami' -> soclab.
- Evidencia: evidencia/evidencia_hardened.txt y capturas/ssh_hardened.pcap

## Límites
- No se probó bypass de autenticación por clave ni vulnerabilidades de OpenSSH.
- fail2ban no mitiga ataques distribuidos, lentos (low-and-slow) ni con IPs rotativas.
- Wireshark/tcpdump no muestran credenciales porque SSH está cifrado; solo metadatos.
- Resultados válidos únicamente para este entorno, versiones y configuración.
- La mitigación probada fue sobre el servicio SSH; no se evaluó el resto del sistema.

## Estructura del repo
- README.md
- evidencia/evidencia_baseline.txt
- evidencia/evidencia_hardened.txt
- evidencia/legit_access.txt
- capturas/ssh_hardened.pcap (y baseline si se conserva)
- configs/99-soclab.conf
- configs/jail.local

## Cómo reproducir
1. Dos VMs Linux en red host-only (VMnet1).
2. En víctima: instalar openssh-server, fail2ban, tcpdump; crear usuario soclab.
3. Prueba 1 sin fail2ban: correr hydra y guardar logs.
4. Aplicar hardening + jail.local; reiniciar servicios.
5. Prueba 2 con hydra y verificar ban + rechazo de conexión.
6. Desbanear y confirmar acceso legítimo por clave.
