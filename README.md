# 💶 Finanz-Cockpit

Verschlüsselte Finanz-Web-App für den Home-Bildschirm von iPhone und iPad.

**Öffnen:** https://henrikdodt18.github.io/finanzen/ → in Safari „Teilen“ → „Zum Home-Bildschirm“

- Jede Person legt beim ersten Öffnen ein eigenes Konto (Benutzername + Passwort) an und sieht nur ihre eigenen Daten.
- Die Daten werden mit dem Passwort verschlüsselt (PBKDF2 + AES-256-GCM) und **nur auf dem eigenen Gerät** gespeichert. Hier im Repo liegen keine Finanzdaten, nur der Programmcode.
- Es gibt kein Zurücksetzen des Passworts. Unter „Mehr“ → „Backup speichern“ regelmäßig eine Sicherung anlegen (z. B. in iCloud Drive).
- **Investieren:** Lege unter Mehr → Konten ein Depot oder Sparkonto an. Einmalanlagen und Sparpläne erfasst du über + → „Investieren“. Investitionen zählen nicht als Ausgabe, sondern erscheinen oben als eigene Kachel „Investiert“. Den aktuellen Depotwert trägst du per Tippen auf das Depot ein, die Differenz wird als Kursgewinn oder -verlust verbucht.
- **Daueraufträge:** Beim Eintragen über + einfach „Dauerauftrag“ statt „Einmalig“ wählen (geht für Ausgaben, Einnahmen, Investieren und Umbuchungen). Die Buchung wird dann automatisch wiederholt. Die Übersicht zeigt getrennt, was aus Daueraufträgen kommt und was einmalig war. Ändern oder beenden unter Mehr → Daueraufträge.
- Wird das App-Icon vom Home-Bildschirm gelöscht, sind die Daten auf diesem Gerät weg. Ein Backup lässt sich danach wieder einspielen.
