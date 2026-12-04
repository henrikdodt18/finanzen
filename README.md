# 💶 Finanz-Cockpit

Verschlüsselte Finanz-Web-App für den Home-Bildschirm von iPhone und iPad.

**Öffnen:** https://henrikdodt18.github.io/finanzen/ → in Safari „Teilen“ → „Zum Home-Bildschirm“

- Jede Person legt beim ersten Öffnen ein eigenes Konto (Benutzername + Passwort) an und sieht nur ihre eigenen Daten.
- Die Daten werden mit dem Passwort verschlüsselt (PBKDF2 mit 600.000 Runden + AES-256-GCM) und **nur auf dem eigenen Gerät** gespeichert. Hier im Repo liegen keine Finanzdaten, nur der Programmcode.
- Es gibt kein Zurücksetzen des Passworts. Unter „Mehr“ → „Backup speichern“ regelmäßig eine Sicherung anlegen (z. B. in iCloud Drive).
- **Investieren:** Lege unter Mehr → Konten ein Depot oder Sparkonto an. Einmalanlagen und Sparpläne erfasst du über + → „Investieren“. Investitionen zählen nicht als Ausgabe, sondern erscheinen oben als eigene Kachel „Investiert“. Den aktuellen Depotwert trägst du per Tippen auf das Depot ein, die Differenz wird als Kursgewinn oder -verlust verbucht.
- **Kontoansicht:** Konto antippen → Buchungen des Monats mit Kontostand nach jeder Buchung, vorgemerkte (zukünftige) Buchungen, „Mit Bank abgleichen“ bzw. „Depotwert aktualisieren“. Kontostände zählen überall nur Buchungen bis heute.
- **Kategorie-Details:** In der Übersicht („Ausgaben nach Kategorie“) oder unter „Budget“ eine Kategorie antippen → alle Buchungen dieser Kategorie im Monat, Vergleich zum Vormonat und Ø 3 Monate, Budget. In „Buchungen“ gibt es zusätzlich einen Kategorie-Filter.
- **Daueraufträge:** Beim Eintragen über + einfach „Dauerauftrag“ statt „Einmalig“ wählen (geht für Ausgaben, Einnahmen, Investieren und Umbuchungen). Mit Startdatum (ab wann), Ausführungstag (1.–31., z. B. Sparplan am 4.), Rhythmus (monatlich, zweimonatlich, vierteljährlich, halbjährlich, jährlich) und optionalem Enddatum; die Buchung wird bis dahin automatisch wiederholt. Die Übersicht zeigt getrennt, was aus Daueraufträgen kommt und was einmalig war. Ändern oder beenden unter Mehr → Daueraufträge.
- Wird das App-Icon vom Home-Bildschirm gelöscht, sind die Daten auf diesem Gerät weg. Ein Backup lässt sich danach wieder einspielen.

## Sicherheit

- Passwort mind. 10 Zeichen mit Stärkeprüfung; ältere Konten werden beim Anmelden automatisch auf 600.000 Runden umgestellt.
- Nach 5 falschen Anmeldeversuchen wachsende Wartezeit (30 s, 60 s, … bis 15 Min).
- Automatische Sperre nach Inaktivität (einstellbar: 1–10 Min) und nach 1 Minute im Hintergrund; im App-Umschalter werden keine Beträge angezeigt.
- 👁-Knopf oben: Beträge verpixeln (z. B. unterwegs).
- Content-Security-Policy: Die Seite darf keine Daten an fremde Adressen schicken und keinen fremden Code laden.
- CSV-Export nur nach Warnhinweis (unverschlüsselt); Erinnerung an ein Backup alle 30 Tage.
- Wichtig: GitHub-Konto mit Zwei-Faktor-Anmeldung schützen – wer den Code ändern kann, könnte sonst Passwörter abgreifen.
