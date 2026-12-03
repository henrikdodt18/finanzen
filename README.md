# 💶 Finanz-Cockpit

Verschlüsselte Finanz-Web-App für den Home-Bildschirm von iPhone und iPad.

**Öffnen:** https://henrikdodt18.github.io/finanzen/ → in Safari „Teilen“ → „Zum Home-Bildschirm“

- Jede Person legt beim ersten Öffnen ein eigenes Konto (Benutzername + Passwort) an und sieht nur ihre eigenen Daten.
- Die Daten werden mit dem Passwort verschlüsselt (PBKDF2 + AES-256-GCM) und **nur auf dem eigenen Gerät** gespeichert. Hier im Repo liegen keine Finanzdaten, nur der Programmcode.
- Es gibt kein Zurücksetzen des Passworts. Unter „Mehr“ → „Backup speichern“ regelmäßig eine Sicherung anlegen (z. B. in iCloud Drive).
- Wird das App-Icon vom Home-Bildschirm gelöscht, sind die Daten auf diesem Gerät weg. Ein Backup lässt sich danach wieder einspielen.
