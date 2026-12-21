# QAT Shield — coupe-circuit d’exécution pour agents d’IA et chaîne de reçus SHA-256 vérifiable

**Langues :** [index des langues](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Português](README.pt-BR.md)

**Les agents agissent. QAT conserve la décision et le reçu.**

**QAT Shield** est le nom public de **QAT** (قَطّ) : un coupe-circuit d’exécution pour les appels d’outils des agents d’IA, et une chaîne de reçus **SHA-256** recalculable hors ligne. Site canonique : [https://qat.steadywrk.app](https://qat.steadywrk.app). Source : [Yousofalali/qat](https://github.com/Yousofalali/qat). Mainteneur : **Yousof Al-Ali Al-Malkawi** (يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

Ce texte s’adresse aux équipes d’ingénierie, de sécurité et de gouvernance. Il met l’accent sur le **règlement européen sur l’IA (AI Act)** et sur la gouvernance d’IA en entreprise : qui a autorisé l’appel, quelle décision a été prise, et comment un tiers peut revérifier le reçu.

## AI Act et gouvernance d’entreprise

L’article 12 du règlement impose, pour les systèmes à haut risque, un enregistrement automatique des événements. Le texte cité n’exige pas l’inaltérabilité ; QAT ajoute une chaîne recalculable. Selon le texte consolidé au 27 juillet 2026, les obligations du chapitre III relatives aux systèmes à haut risque s’appliquent de façon différée : à partir du 2 décembre 2027 pour l’annexe III, et du 2 août 2028 pour l’annexe I. Cette page ne les présente pas comme déjà en vigueur. L’applicabilité à un système donné relève du conseil juridique et de l’audit.

En entreprise, le besoin opérationnel est plus étroit et plus immédiat : un agent de code ou un serveur MCP ne doit pas exécuter un appel hors politique, et l’équipe doit pouvoir montrer le refus ou l’autorisation après coup. Relier un reçu à une exigence de journalisation n’est pas une certification. Voir [CONTROL_MAPPING.md](../CONTROL_MAPPING.md) et [ENTERPRISE.md](../ENTERPRISE.md).

Le RGPD demande de pouvoir rendre compte des traitements. QAT conserve des empreintes d’arguments, pas les arguments bruts. Cela ne remplace ni le registre des traitements ni l’analyse d’impact.

## Comportement à l’exécution

- **Refus par défaut.** Sans périmètre valide, pas d’action. Les jetons de capacité Ed25519 lient l’opération, la cible et la durée de vie, et peuvent être révoqués avant l’appel.
- **Porte stdio MCP.** `qat proxy` décide chaque `tools/call`. Un appel refusé reçoit une erreur JSON-RPC et n’atteint pas le processus enfant.
- **Clients existants.** `qat wrap` réécrit le lancement des serveurs stdio MCP détectés pour passer par `qat proxy`. `qat wrap --undo` restaure les fichiers.
- **Chaîne de reçus.** Le registre du dépôt calcule **BLAKE3** et **SHA-256** sur le préimage canonique et signe en Ed25519. `qat proof verify` contrôle un `.qat-proof` Sijill hors ligne. Les reçus de session du site public forment une chaîne de hachage SHA-256. Pour détecter une réécriture complète du fichier, épinglez la tête de chaîne ou exportez une preuve signée.
- **Vérification hors ligne.** Aucun service hébergé n’est requis. Sans `--public-key`, le contrôle montre seulement la cohérence interne sous la clé embarquée.

Le site public illustre le crochet pré-outil : le code `0` autorise, le code `2` bloque. L’arbre actuel de ce dépôt est le cœur ouvert : périmètre, proxy, registre et vérificateur. La référence des commandes est [COMMANDS.md](../COMMANDS.md). La commande `qat kill` n’existe pas dans cet arbre.

## Démarrage

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

À lire ensuite : [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md).

Site produit : [https://qat.steadywrk.app](https://qat.steadywrk.app).

## Limites

- Un outil qui contourne le crochet ou le proxy n’est pas couvert. L’isolation forte exige une VM ou un conteneur.
- La politique lit la forme des arguments, pas l’intention de la commande.
- Quiconque détient les clés de signature peut resigner l’historique. Épinglez la clé publique lors de la vérification.
- Aucune revendication de maturité de production, de certification ou de rang de marché. Les mesures publiées sont dans [CLAIMS.md](../CLAIMS.md).
- L’exécution Linux / Ring-0 reste non vérifiée dans le jeu de revendications publié.

## Licence

Le code original est sous Apache-2.0. L’exception eBPF figure dans [NOTICE](../../NOTICE).

Mainteneur : **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
