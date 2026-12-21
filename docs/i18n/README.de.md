# QAT Shield — Laufzeit-Not-Aus für KI-Agenten und prüfbare SHA-256-Belegkette

**Sprachen:** [Sprachindex](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Français](README.fr.md) · [Español](README.es.md) · [Português](README.pt-BR.md)

**Agenten handeln. QAT hält Entscheidung und Beleg fest.**

**QAT Shield** ist der öffentliche Name von **QAT** (قَطّ): ein Laufzeit-Not-Aus für Werkzeugaufrufe von KI-Agenten und eine **SHA-256**-Belegkette, die sich ohne Netz nachrechnen lässt. Kanonische Seite: [https://qat.steadywrk.app](https://qat.steadywrk.app). Quelle: [Yousofalali/qat](https://github.com/Yousofalali/qat). Maintainer: **Yousof Al-Ali Al-Malkawi** (يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

Dieser Text richtet sich an Engineering-, Security- und Compliance-Teams im deutschsprachigen Raum. Im Vordergrund stehen die **EU-KI-Verordnung (AI Act)**, die **DSGVO**-Nachvollziehbarkeit und die **kryptographische Offline-Prüfung**.

## AI Act, DSGVO und prüfbare Betriebsnachweise

Artikel 12 der KI-Verordnung verlangt für Hochrisiko-Systeme eine automatische Ereignisaufzeichnung. Der zitierte Wortlaut verlangt keine Manipulationssicherheit; QAT liefert darüber hinaus eine nachrechenbare Kette. Nach dem konsolidierten Stand vom 27. Juli 2026 gelten die Kapitel-III-Pflichten für Hochrisiko-Systeme zeitversetzt: ab 2. Dezember 2027 für Anhang III und ab 2. August 2028 für Anhang I. Diese Seite behandelt jene Pflichten nicht als bereits in Kraft. Die Einordnung eines konkreten Systems bleibt Sache von Rechtsberatung und Prüfung.

Für die DSGVO zählt die Nachvollziehbarkeit von Verarbeitungsvorgängen, die ein Agent über Werkzeuge auslöst: welche Entscheidung fiel, welche Regel griff, und ob der Beleg später noch unverändert ist. QAT speichert Argument-Digests, nicht die Rohargumente. Das ersetzt kein Verzeichnis von Verarbeitungstätigkeiten und keine Datenschutz-Folgenabschätzung. Es liefert einen technischen Beleg für den vermittelten Aufruf.

Die Zuordnung einzelner Nachweisarten zu Kontrollsätzen steht in [CONTROL_MAPPING.md](../CONTROL_MAPPING.md). Eine Zuordnung ist keine Konformitätsbewertung und keine Zertifizierung.

## Was zur Laufzeit geschieht

- **Standardmäßig verweigern.** Ohne gültigen Scope keine Aktion. Ed25519-Capability-Token binden Operation, Ziel und TTL und lassen sich vor dem Aufruf widerrufen.
- **stdio-MCP-Tor.** `qat proxy` entscheidet jeden `tools/call`. Ein abgelehnter Aufruf erhält einen JSON-RPC-Fehler und erreicht den Kindprozess nicht.
- **Bestehende Clients.** `qat wrap` schreibt erkannte stdio-MCP-Starts so um, dass sie über `qat proxy` laufen. `qat wrap --undo` stellt die Dateien wieder her.
- **Belegkette.** Das Ledger im Repository bildet den kanonischen Preimage mit **BLAKE3** und **SHA-256** ab und signiert mit Ed25519. `qat proof verify` prüft ein Sijill-`.qat-proof` offline. Die Sitzungsbelege der öffentlichen Seite sind eine SHA-256-Hashkette. Wer eine komplette Neuberechnung der Datei erkennen muss, fixiert den Kettenkopf oder exportiert einen signierten Nachweis.
- **Offline prüfen.** Die Prüfung braucht keinen gehosteten Dienst. Ohne `--public-key` zeigt sie nur die Selbstkonsistenz unter dem eingebetteten Schlüssel.

Die öffentliche Seite zeigt den Pre-Tool-Hook: Exit `0` erlaubt, Exit `2` blockiert. Der aktuelle Baum dieses Repositoriums ist der offene Kern aus Scope, Proxy, Ledger und Prüfer. Maßgeblich für Befehle ist [COMMANDS.md](../COMMANDS.md). Ein CLI-Befehl `qat kill` ist in diesem Baum nicht enthalten.

## Einstieg

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

Weiterlesen: [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md).

Produktseite: [https://qat.steadywrk.app](https://qat.steadywrk.app).

## Grenzen

- Werkzeuge, die Hook oder Proxy umgehen, liegen außerhalb der Abdeckung. Harte Isolation braucht VM oder Container.
- Die Policy prüft Argumentformen, nicht die Absicht eines Befehls.
- Wer die Signaturschlüssel besitzt, kann Geschichte neu signieren. Deshalb den öffentlichen Schlüssel bei der Prüfung fest vorgeben.
- Keine Aussage zu Produktionsreife, Zertifizierung oder Marktrang. Gemessene Aussagen stehen in [CLAIMS.md](../CLAIMS.md).
- Die Linux-/Ring-0-Laufzeit ist in der veröffentlichten Aussagenmenge unverifiziert.

## Lizenz

Eigener Code steht unter Apache-2.0. Die eBPF-Ausnahme steht in [NOTICE](../../NOTICE).

Maintainer: **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
