# Check-Network

**Contrôle de la santé et de la sécurité réseau de Windows 10 / 11, en lecture seule.**
Un lancement, un rapport dans la console, un rapport HTML : ma connexion est-elle saine, mon DNS fait-il ce que je crois, et quelque chose sur ma machine expose-t-il ou laisse-t-il fuiter plus que prévu ?

Version actuelle : **v5.10.3**

🇬🇧 [English version → README.md](README.md)

---

## Sommaire

- [Pourquoi ce script est utile](#pourquoi-ce-script-est-utile)
- [Captures d'écran](#captures-décran)
- [Ce qu'il fait (et ne fait pas)](#ce-quil-fait-et-ne-fait-pas)
- [Prérequis](#prérequis)
- [Premier lancement](#premier-lancement-pas-à-pas)
- [Raccourci bureau](#raccourci-bureau)
- [Paramètres](#paramètres)
- [Lire l'affichage de la console](#lire-laffichage-de-la-console)
- [Ce que vérifie chaque section](#ce-que-vérifie-chaque-section)
- [Scores](#scores)
- [Rapports](#rapports)
- [Intégrations optionnelles (NextDNS, Block-Telemetry)](#intégrations-optionnelles-nextdns-block-telemetry)
- [Liste d'autorisation des racines de confiance](#liste-dautorisation-des-racines-de-confiance)
- [Confidentialité](#confidentialité)
- [Dépannage](#dépannage)
- [Journal des modifications](#journal-des-modifications)

---

## Pourquoi ce script est utile

Windows répartit l'information réseau à de nombreux endroits : Paramètres, `ipconfig`, `netstat`, la console du pare-feu, le fichier hosts, le gestionnaire de certificats, `netsh wlan`… et aucun ne dit si l'**ensemble** est correct.

Check-Network exécute des dizaines de vérifications en une seule passe et transforme les données brutes en un **statut par ligne** (OK / WARNING / ERROR / UNKNOWN / INFO), **trois scores sur 100** et un indice de **couverture** qui dit quelle part de l'analyse a réellement pu être vérifiée. Il permet de :

- **Diagnostiquer une connexion lente ou instable** : latence et gigue vers la box (ICMP), perte de paquets, débit réel en download/upload comparé à **votre propre débit habituel**, vitesse de liaison, taux d'erreurs de l'interface, signal Wi-Fi.
- **Vérifier la configuration DNS** : quels serveurs DNS sont réellement utilisés, si le DNS chiffré (DoH/DoT) est **prouvé** actif, s'il existe une fuite DNS ou une application / un navigateur qui contourne votre résolveur, si votre fournisseur détourne des noms qui n'existent pas.
- **Repérer l'exposition côté sécurité** : chaque programme à l'écoute sur le réseau est identifié par le **chemin réel et la signature numérique** de son exécutable (et non par son nom) ; SMBv1, partages ouverts, partage de connexion (ICS), proxys, NetBIOS et LLMNR, certificats racines comparés à **la liste de confiance officielle de Microsoft**, redirections dans le fichier hosts, changement de l'adresse MAC de la passerelle (usurpation ARP).
- **Suivre l'évolution** : chaque lancement est comparé au rapport JSON précédent, **valeur par valeur**, y compris les vérifications qui ont disparu, et une courbe du score est tracée dans le rapport HTML.

Il est pensé pour être **compris par des non-experts** : chaque ligne de la console indique ce qui a été vérifié, la valeur trouvée et si tout va bien. Quand une vérification n'a pas pu s'exécuter, il le dit (`?`) au lieu de la compter silencieusement comme bonne.

## Captures d'écran

<p align="center">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Network/main/screenshots/01-banner-sysinfo.png" width="49%">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Network/main/screenshots/04-banner-html.png" width="49%">
</p>

Davantage dans [`screenshots/`](https://github.com/NephVx2/Check-Network/tree/main/screenshots) : sortie console section par section, et le rapport HTML complet.

---

## Ce qu'il fait (et ne fait pas)

**Il inspecte uniquement.** Il ne modifie jamais votre DNS, votre pare-feu, votre fichier hosts, votre proxy, vos certificats ni vos paramètres réseau.

Ce qu'il écrit, lit ou envoie :

| Action | Détails |
|---|---|
| Écrit des rapports | Un fichier CSV, un HTML et un JSON, par défaut dans `<votre Bureau>\Maintenance_Reports\Check Network` (UTF-8 avec BOM, sous Windows PowerShell 5.1 comme sous PowerShell 7). `-OutputDir` choisit un autre dossier, voir [Rapports](#rapports) |
| Supprime d'anciens rapports | **Rien par défaut.** Uniquement si vous passez `-PurgeDays <n>` : les fichiers `Network_Report_*` (CSV / HTML / JSON) placés directement dans le dossier des rapports (pas dans les sous-dossiers), de plus de *n* jours |
| Test de débit | `speed.cloudflare.com` : téléchargement jusqu'à environ **65 Mo** (une sonde de 5 Mo, puis 2 passes de 8 à 30 Mo calibrées pour durer ~2 s) et envoi jusqu'à environ **46 Mo** (une sonde de 1 Mo, puis 3 passes de 4 à 15 Mo). Moins sur une liaison lente. À sauter avec `-SkipSpeedTest` sur une connexion limitée |
| Autre trafic réseau | Test de portail captif (`msftconnecttest.com`, HTTP simple) ; pings ICMP et sondes TCP/UDP vers votre routeur et vos serveurs DNS ; une connexion TCP (aucune donnée envoyée) vers `1.1.1.1` / `9.9.9.9` / `8.8.8.8` sur le port 443 pour prouver l'accès à Internet ; résolution DNS de 3 domaines connus plus 5 noms aléatoires inexistants (pour mesurer la latence hors cache et détecter le détournement NXDOMAIN) ; une requête vers `test.nextdns.io` **uniquement si NextDNS est détecté** ; `certutil -generateSSTFromWU` télécharge la liste actuelle des racines de confiance de Microsoft depuis Windows Update (fichier temporaire, supprimé ensuite) |
| Lit (lecture seule) | Le fichier hosts, les magasins de certificats (machine et utilisateur courant), la liste des processus en cours et la signature numérique de leurs exécutables, les réglages DoH de Chrome / Edge / Brave (`Local State`, stratégies) et de Firefox (`prefs.js`), quelques stratégies du client DNS dans le registre, le GUID machine de Windows (uniquement pour calculer un hash, voir [Rapports](#rapports)), et le [fichier d'autorisation](#liste-dautorisation-des-racines-de-confiance) optionnel placé à côté du script |
| Paramètres de session | `Set-ExecutionPolicy Bypass` pour la session PowerShell en cours uniquement |
| Notification | Une notification Windows avec le score en fin d'exécution |

Rien de votre machine n'est envoyé : les seules données qui sortent sont le trafic listé ci-dessus. Les mots de passe Wi-Fi ne sont **jamais** lus (seule la présence d'une clé est vérifiée), et l'identifiant de votre profil NextDNS est masqué dans les rapports. Le rapport HTML lui-même ne fait aucune requête vers Internet quand vous l'ouvrez (ni police, ni script, ni image externe).

## Prérequis

- Windows 10 ou Windows 11.
- PowerShell 5.1 (intégré à Windows) ou PowerShell 7+.
- Droits administrateur (le script s'auto-élève via une invite UAC s'il est lancé depuis une session non élevée ; la relance élevée utilise la **même édition de PowerShell** que celle depuis laquelle vous l'avez lancé : `powershell.exe` ou `pwsh.exe` ; un dossier donné avec `-OutputDir` lui est transmis sous forme de chemin absolu). *Limite connue :* si vous vous élevez avec un compte administrateur **différent** de celui avec lequel vous êtes connecté, l'exécution élevée lit les données par utilisateur de ce compte (réglages des navigateurs, certificats de l'utilisateur courant, Bureau par défaut). Lancez le script depuis une fenêtre déjà élevée de votre propre compte, ou utilisez `-OutputDir` pour garder les rapports où vous le souhaitez.
- L'accès Internet est nécessaire pour le test de débit, la détection de portail captif, la preuve d'accès à Internet, la preuve NextDNS et le téléchargement de la liste de certificats racines de Microsoft. Sans lui, ces lignes passent en `UNKNOWN` (ou en erreur explicite « no outbound connectivity ») et la vérification des certificats racines retombe sur un test par noms plus faible, signalé `UNKNOWN`. Toutes les autres vérifications fonctionnent hors ligne.
- Les sections Wi-Fi n'apparaissent que si une connexion Wi-Fi est détectée.
- Fonctionne sur Windows en anglais comme en français : l'affichage du script est en anglais, et la sortie de `netsh wlan` qu'il lit est analysée dans les deux langues.
- Optionnel : le client de bureau NextDNS et le bloc Block-Telemetry dans le fichier hosts. Sans eux, les lignes correspondantes sont purement informatives (voir [Intégrations optionnelles](#intégrations-optionnelles-nextdns-block-telemetry)).
- Si le script est signé numériquement (recommandé en environnement `-ExecutionPolicy AllSigned`/`RemoteSigned`) : le certificat de signature doit être approuvé sur la machine cible. Toute modification du script invalide sa signature : signez-le à nouveau après l'avoir modifié.

---

## Premier lancement (pas à pas)

1. Copier `Check-Network.ps1` sur la machine cible.

2. Ouvrir PowerShell en tant qu'administrateur (recommandé : le script s'auto-élève de toute façon via une invite UAC, mais l'exécuter dans une fenêtre déjà élevée garde l'affichage dans votre fenêtre, au lieu d'une nouvelle fenêtre qui se ferme à la fin de `-SelfTest`).

   Puis se placer dans le dossier qui contient le script (adapter le chemin ; garder les guillemets s'il contient des espaces) :

   ```powershell
   cd "$HOME\Downloads"
   ```

3. **Débloquer le script** s'il a été téléchargé depuis Internet. Windows marque les fichiers téléchargés, et la politique d'exécution de PowerShell (`RemoteSigned`, par exemple) refuse de lancer un script marqué. Depuis le dossier du script :

   ```powershell
   Unblock-File .\Check-Network.ps1
   ```

   Si PowerShell indique plutôt que l'exécution de scripts est désactivée sur ce système (la politique par défaut de Windows est `Restricted`), autoriser d'abord les scripts pour le compte courant (la modification ne s'applique qu'à ce compte, pas à toute la machine) :

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

   Toujours bloqué ? Voir le [guide pas à pas](https://github.com/NephVx2/Script-blocked-Look-at-this/blob/main/README_POWERSHELL_FRENCH.md).

4. Lancer d'abord le self-test : aucune analyse réseau, aucun rapport écrit, aucune modification système :

   ```powershell
   .\Check-Network.ps1 -SelfTest
   ```

   Exécute 338 assertions internes (scores, plafonds de pénalité et score global, notation de la perte de paquets et des paquets écartés, règles de confiance des processus, analyse du fichier hosts, comparaison de rapports, étiquette machine, résolution du dossier de rapports, lecture de la réponse NextDNS, gestion des longueurs de préfixe IPv6, logique du filtre `-Category`, et plus) et affiche `Result: 338 / 338 assertions passed` quand tout va bien.

5. Lancer l'analyse complète :

   ```powershell
   .\Check-Network.ps1
   ```

   Elle prend un moment selon la machine et la connexion (le test de débit et le téléchargement de la liste Microsoft sont les étapes les plus visibles). Suivre la console : les sections numérotées s'affichent une fois l'analyse terminée, une ligne par vérification avec une icône `✓` / `!` / `✗` / `?` / `·`.

6. À la fin, la console affiche un cadre **ANALYSIS COMPLETE** avec les trois scores, le score global, la **couverture**, suivis de jusqu'à 5 constats `ERROR`, 5 `WARNING` et 5 vérifications non vérifiées (`?`) pour une lecture immédiate sans ouvrir le rapport HTML.

7. Répondre `Y` (Yes) pour ouvrir le rapport HTML généré (la question est ignorée avec `-Silent`). Commencer par les alertes en haut, puis utiliser la barre de recherche et le filtre par statut pour aller vers une vérification précise.

8. Aux **deuxième lancement et suivants**, la section **Comparison** liste ce qui a changé depuis le rapport précédent **de ce PC** (changements de statut, changements de valeur, vérifications disparues et nouvelles), le rapport HTML trace l'évolution du score global, et après trois rapports comparables le verdict du débit devient relatif à **votre propre débit habituel**.

9. Si une ligne est peu claire ou inattendue (serveur DNS inconnu, certificat racine inhabituel, port exposé), ne pas se fier uniquement au libellé : vérifier auprès de votre routeur, de votre fournisseur d'accès ou de l'éditeur du logiciel avant de modifier quoi que ce soit. Le script inspecte seulement, il ne corrige rien.

---

## Raccourci bureau

Pour un lancement en un clic, créez un raccourci avec l'une de ces cibles :

| Shell | Cible |
|---|---|
| Windows PowerShell 5.1 (inclus) | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Chemin\Vers\Check-Network.ps1"` |
| PowerShell 7 | `pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Chemin\Vers\Check-Network.ps1"` |

| Option | Signification |
|---|---|
| `-NoProfile` | Démarre sans charger votre profil PowerShell (plus rapide, comportement prévisible) |
| `-ExecutionPolicy Bypass` | Autorise l'exécution de ce script quelle que soit la stratégie de la machine, pour cette session uniquement |
| `-File "…"` | Le script à exécuter. Gardez les guillemets si le chemin contient des espaces |

Le script demande lui-même l'élévation ; inutile de cocher « Exécuter en tant qu'administrateur » dans le raccourci.

## Paramètres

| Paramètre | Description |
|---|---|
| `-Silent` | Aucun affichage console : génère les fichiers et affiche seulement la notification. Utile pour une tâche planifiée |
| `-SelfTest` | Valide les fonctions clés du script (scores, analyse, comparaison, règles de confiance…) puis quitte, sans analyser le réseau |
| `-Category <liste>` | Limite les sections optionnelles / lentes. Valeurs : `Speed`, `RootCerts`, `WiFi`, `Comparison`. Par défaut : `All`. Les contrôles de base s'exécutent toujours |
| `-SkipSpeedTest` | Saute le test de download/upload (pratique sur connexion limitée ou en tâche planifiée) |
| `-PurgeDays <n>` | Supprime les fichiers `Network_Report_*` de plus de *n* jours dans le dossier des rapports. Par défaut `0` : **désactivé**, rien n'est supprimé sans votre demande |
| `-OutputDir <chemin>` | Dossier des rapports CSV / HTML / JSON, et de l'historique lu par la comparaison. Les variables d'environnement sont développées et un chemin relatif part de l'emplacement courant. Le dossier est créé si besoin ; s'il ne peut pas être créé ou écrit, le script **s'arrête avec une erreur** au lieu d'écrire ailleurs. Par défaut : voir [Rapports](#rapports) |

Exemples :

```powershell
.\Check-Network.ps1                          # exécution complète
.\Check-Network.ps1 -SkipSpeedTest           # sans test de débit
.\Check-Network.ps1 -Category Speed,WiFi     # contrôles de base + débit + Wi-Fi uniquement
.\Check-Network.ps1 -Silent -PurgeDays 90   # tâche planifiée, supprime les rapports de plus de 90 jours
.\Check-Network.ps1 -OutputDir "D:\Rapports\Reseau"   # rapports dans un autre dossier
.\Check-Network.ps1 -SelfTest                # valide le script lui-même
```

Un lancement partiel (`-Category`) écrit un rapport plus petit : il n'est jamais utilisé comme base de la comparaison suivante.

Chaque dossier de rapports a **son propre historique** : avec un autre `-OutputDir`, la comparaison, la référence de débit et la courbe du score repartent de zéro.

## Lire l'affichage de la console

Le rapport est découpé en sections numérotées et encadrées. Chaque vérification tient sur une ligne :

```
   ✓  Gateway         │ Latency to xxx.xxx.x.x
                      │ Median 1 ms | Avg 0.6 ms | Min <1 ms | Max 1 ms | Jitter 0.4 ms (ICMP, 10/10 probes)
   !  DNS Leak        │ LLMNR : Enabled (default): names that DNS cannot resolve are asked to the whole LAN…
   ?  NextDNS         │ Active DNS : Not verified: test.nextdns.io did not answer (…)
   ✗  Speed           │ Download (Cloudflare) : 31 Mbps (2 × 8 MB, runs 30 / 32) — 3% of your median (920 Mbps over 5 runs)
   ·  NextDNS         │ Installation : Not detected
```

Colonnes : **icône** · **catégorie** · `│` · **vérification** `:` **valeur**. Les valeurs longues passent à la ligne suivante, alignées sous le `│`.

Les libellés de la console sont en anglais (ils sont identiques sur une machine Windows française ou anglaise).

| Icône | Couleur | Signification |
|---|---|---|
| `✓` | Vert | **OK** : rien à faire |
| `!` | Jaune | **WARNING** : à regarder, pas forcément un problème (−5 points sur le score concerné) |
| `✗` | Rouge | **ERROR** : un vrai problème ou une valeur clairement risquée (−15 points) |
| `?` | Magenta | **UNKNOWN** : la vérification n'a pas pu s'exécuter (pas d'Internet, commande indisponible, réponse inattendue). Ce n'est **pas un constat**, mais ce n'est pas « bon » non plus : −3 points et une couverture plus basse |
| `·` | Cyan | **INFO** : information, sans effet sur le score |

Les pénalités sont plafonnées par catégorie (au plus −10 pour les alertes, −30 pour les erreurs et −9 pour les vérifications inconnues dans une même catégorie) : une longue liste de lignes similaires ne peut pas, à elle seule, faire sombrer un score ; chaque ligne reste visible dans le rapport.

À la fin, un cadre vert **ANALYSIS COMPLETE** affiche les trois scores sous forme de jauges (`█████░░░`), le score global, le nombre total de vérifications avec les compteurs OK / WARN / ERROR / UNKNOWN, la **couverture**, et les cinq premières erreurs, alertes et vérifications non vérifiées pour agir sans ouvrir le rapport HTML. Les chemins des fichiers générés suivent, précédés de `»`.

## Ce que vérifie chaque section

### 1. Système et connexion
- **System / Connection / Interfaces** : version de Windows, type de connexion (Ethernet, Wi-Fi, VPN), carte principale (choisie d'après la métrique effective des routes) et état de chaque carte réseau.
- **IP / Gateway** : adresses IPv4 / IPv6, passerelle par défaut, serveurs DNS par interface. Un serveur DNS public absent de la liste des résolveurs connus déclenche une alerte : ce peut être celui de votre fournisseur d'accès ou un serveur inattendu.
- **Latence de la passerelle** : 10 sondes ICMP vers votre routeur, indiquées en médiane, moyenne, min, max et gigue. Médiane ≤ 25 ms OK, ≤ 50 ms alerte, au-delà erreur. Si le routeur filtre l'ICMP, des poignées de main TCP sur les ports 80 / 443 / 53 sont utilisées et le protocole est écrit dans le résultat ; si rien ne répond, l'état ARP distingue « le routeur filtre les sondes » (info) de « routeur injoignable » (erreur). La **perte de paquets** est aussi indiquée : 0 % OK, ≤ 25 % alerte, au-delà erreur. Une liaison Wi-Fi peut avoir une bonne latence tout en perdant des paquets.
- **Speed** : téléchargement et envoi via Cloudflare, mesurés avec un client en flux continu sur un transfert calibré pour durer environ deux secondes (un test de 4,8 Mo ne mesure que le démarrage lent de TCP). La taille des données reçues est vérifiée : un portail captif ou un proxy qui répond à la place du serveur de test donne `UNKNOWN`. Tant que trois rapports précédents n'existent pas, des seuils fixes s'appliquent (download ≥ 50 Mbps OK, ≥ 10 alerte ; upload ≥ 10 Mbps OK, ≥ 2 alerte). Ensuite le verdict est **relatif à votre propre médiane des cinq derniers lancements** : download OK à partir de 60 %, alerte à partir de 30 % ; upload (plus bruité, médiane de trois passes) OK à partir de 50 %, alerte à partir de 25 %. Une ligne domestique très rapide et une ligne à 30 Mbps sont toutes deux jugées par rapport à ce qu'*elles* délivrent d'habitude.
- **Performance / Network Stats** : vitesse de liaison négociée (≥ 100 Mbps OK), puis deux contrôles distincts sur la carte principale. **Errors** compte les vraies erreurs de paquets (trames corrompues) : aucune = OK, moins de 0,1 % du trafic = alerte, au-delà erreur. **Discarded packets** sont les paquets que la carte a écartés de ses files de réception/émission : ils sont affichés à titre d'information, avec le cumul, le chiffre mesuré pendant l'exécution et celui mesuré pendant le test de débit, et ne déclenchent une alerte que si au moins 10 % des paquets vus pendant l'exécution ont été écartés. Ils ne comptent jamais comme une erreur.
- **Routing** : route(s) par défaut. Plusieurs routes par défaut (par exemple Wi-Fi et Ethernet en même temps) déclenchent une alerte.
- **IPv6** : IPv6 activé ou non, et sur combien d'interfaces connectées.

### 2. Internet et portail captif
- **Internet** : résolution DNS de domaines de test, joignabilité de vos serveurs DNS, et **connectivité générale**, qui est *prouvée* par une connexion TCP vers des adresses publiques connues (sans DNS) ou par le test de connectivité HTTP. Des réponses DNS seules ne sont pas acceptées comme preuve (un routeur ou un cache peut répondre alors que la ligne est coupée).
- **Network** : détection de portail captif (Wi-Fi d'hôtel, de café ou d'aéroport qui vous redirige vers une page de connexion).

### 3. DNS, NextDNS et fuites
- **DNS** : temps de résolution de domaines courants (après une requête de chauffe, pour que la première résolution ne fausse pas le chiffre), **latence hors cache** (noms aléatoires inexistants qui ne peuvent jamais être en cache : le vrai trajet jusqu'à votre résolveur), et vérification que le fournisseur ne détourne pas les noms qui n'existent pas (**NXDOMAIN behaviour**) ni ne renvoie d'adresses inattendues.
- **NextDNS / DoH Windows / DNS Leak / Bypass DNS / IPv6 Leak** : voir [Intégrations optionnelles](#intégrations-optionnelles-nextdns-block-telemetry). Sans NextDNS, les lignes NextDNS sont simplement `INFO` ; les contrôles de résolution de noms ci-dessous s'exécutent toujours.
  - **LLMNR** : activé par défaut dans Windows : les noms que le DNS ne sait pas résoudre sont demandés à tout le réseau local par multicast et peuvent être usurpés. Désactivé par stratégie = OK, sinon alerte.
  - **Smart multi-homed resolution** : avec plusieurs interfaces actives qui ont chacune des serveurs DNS, Windows peut les interroger toutes en parallèle et laisser partir des requêtes hors de votre résolveur.
  - **IPv6 DNS** : classé sans aucune liste de fournisseurs : *le routeur lui-même* (son adresse encode la MAC de la passerelle), *un autre appareil du réseau local* (info : vérifier qu'il est bien le vôtre ; « le réseau local » est défini par la vraie longueur de préfixe de vos adresses et vos routes on-link, pas par un /64 fixe), *externe* (alerte), ou NextDNS.
- **DNS Cache** : classe le contenu actuel du cache DNS de Windows : infrastructure légitime, télémétrie connue, domaines bloqués (résolus vers `0.0.0.0` / `::`), noms suspects (domaines générés algorithmiquement, extensions dangereuses, motifs de malware), **domaines de tunnel et de DNS dynamique** (`ngrok`, `trycloudflare`, `duckdns`, `no-ip`… = alerte) et **hébergement partagé** (`azurewebsites.net`, `cloudfront.net`, `amazonaws.com`, `sharepoint.com`… = info, compté et illustré par des exemples : n'importe qui peut y publier, ils ne sont donc pas traités comme « légitimes » ; un nom de style phishing comme `microsoft-login.azurewebsites.net` est une alerte). Avec un filtre DNS comme NextDNS, l'essentiel du cache est composé des entrées de votre fichier hosts : le cache ne montre que ce qui est passé par le résolveur de Windows.
- **Hosts File** : chaque entrée est analysée (commentaires, tabulations, plusieurs noms par ligne). Les domaines redirigés vers rien sont comptés une fois chacun. **Les redirections vers une vraie adresse sont signalées** : erreur pour les domaines critiques (Microsoft, Google, GitHub, PayPal, NextDNS…), alerte pour toute entrée non nulle dans le bloc Block-Telemetry ou toute adresse publique, info pour les correspondances privées / LAN (Docker, NAS). Rediriger vers rien les domaines de Windows Update, de Defender ou de révocation de certificats est une alerte. Le **SHA-256** du fichier est enregistré et comparé au rapport précédent, et la ligne de couverture indique combien de domaines bloqués ont été vus dans le cache DNS. L'âge du fichier est purement informatif.

### 4. Sécurité réseau
- **Firewall / Network Profile** : les trois profils du pare-feu (Domaine / Privé / Public) doivent être actifs ; catégorie du réseau actuel (Public est la plus restrictive).
- **TCP Ports / UDP Ports** : ports en écoute sur toute adresse non loopback (l'adresse générique *et* une adresse LAN précise). Les services sensibles (FTP, Telnet, SMB, RDP…) sont signalés, avec le processus concerné.
- **Processes** : chaque programme à l'écoute sur le réseau (tout port) est identifié par le **chemin réel** de son exécutable et sa **signature Authenticode**, jamais par son nom. Les processus signés Windows sont ignorés ; les autres signatures valides sont listées en info avec l'éditeur ; un programme non signé dans Program Files est une alerte ; un programme non signé dans un dossier modifiable par l'utilisateur (Downloads, AppData, Temp…), un fichier signé puis modifié, ou un `svchost.exe` exécuté hors de `System32` est une erreur.
- **Connections / Outbound** : connexions TCP établies et connexions sortantes de chaque processus, identifiés de la même façon (tout port sauf DNS). Un port distant de type backdoor (4444, 1337, 31337, 6666–6669, 9001…) est une erreur **uniquement si le processus n'est pas fiable** ; un jeu ou un client IRC avec une signature valide n'est pas signalé. Les protocoles d'administration à distance (SSH, Telnet, RDP, VNC, WinRM) sont listés en info (alerte depuis un programme non signé dans un dossier modifiable par l'utilisateur).
- **SMB** : partages non par défaut et activation ou non du protocole obsolète et vulnérable SMBv1.
- **Proxy** : paramètres de proxy WinINET et WinHTTP (un proxy que vous n'avez pas configuré peut intercepter le trafic). Une lecture qui échoue est signalée `UNKNOWN`, jamais « accès direct ».
- **NetBIOS** : état de NetBIOS sur TCP/IP (un risque sur les réseaux publics).
- **ARP** : adresses MAC en double dans le cache ARP (signe classique d'usurpation ARP) et **suivi de la MAC de la passerelle** : l'adresse MAC du routeur est enregistrée et comparée au rapport précédent pour la même passerelle et le même nom de réseau ; un changement est une alerte (routeur remplacé, ou usurpation ARP).
- **Certificates** : certificats racines (magasins machine **et** utilisateur courant) comparés par empreinte à **la liste de confiance officielle de Microsoft**, téléchargée à la volée. Les racines historiques de Microsoft (signature de code, horodatage, Secure Boot) sont reconnues et listées ; les racines que vous avez acceptées volontairement peuvent être déclarées dans une [liste d'autorisation](#liste-dautorisation-des-racines-de-confiance) ; tout le reste est une alerte (info sur un PC joint à un domaine pour le magasin machine, où les AC internes sont normales).
- **ICS** : partage de connexion Internet de Windows, qui transforme votre PC en routeur.

### 5. Wi-Fi et historique
- **Wi-Fi** : SSID, authentification (WPA3 / WPA2 OK, WPA alerte, WEP / ouvert erreur), signal (≥ 70 % OK, ≥ 40 % alerte), standard radio et canal.
- **Wi-Fi History** : profils Wi-Fi enregistrés et leur type d'authentification ; les réseaux faibles ou ouverts auxquels vous vous êtes déjà connecté sont signalés.

### 6. Comparaison et évolution
- **Comparison** : différences avec le dernier rapport complet **de ce PC** (voir [Rapports](#rapports)). Les mesures volatiles (débit, latences, compteurs, liste des connexions sortantes…) sont ignorées ou comparées par statut seulement ; tout le reste est comparé **par valeur** (un serveur DNS, une passerelle, un état de pare-feu ou un nombre de certificats qui a changé tout en restant « OK » est listé). Le résumé donne le nombre de changements de statut, de changements de valeur, de vérifications **disparues** et de nouvelles vérifications. Une vérification devenue WARNING / ERROR est listée sans être pénalisée deux fois.
- **Maintenance** : nombre d'anciens rapports purgés.

## Scores

Chaque ligne WARNING retire **5 points**, chaque ERROR **15 points** et chaque UNKNOWN **3 points** au score auquel elle appartient (avec les plafonds par catégorie décrits [plus haut](#lire-laffichage-de-la-console)). Il y a trois scores, tous à 100 au départ :

| Score | Couvre |
|---|---|
| **Connectivity** | Passerelle, débit, interfaces, routage, signal Wi-Fi, IPv6, accès à Internet |
| **Security** | Pare-feu, ports, processus, SMB, proxy, certificats, ARP, exposition réseau, sécurité Wi-Fi |
| **DNS** | Serveurs DNS, résolution, NextDNS, fuites, cache DNS, fichier hosts |

La **couverture** est la part des vérifications à verdict (OK / WARNING / ERROR / UNKNOWN) qui ont réellement pu être vérifiées. Le **score global** est la plus basse de trois valeurs : la moyenne des trois scores, *le score le plus faible + 20* (une zone faible ne peut pas être diluée dans la moyenne) et la couverture (le score ne peut pas dépasser ce qui a été vérifié).

États affichés dans la console : **EXCELLENT** ≥ 90 · **GOOD** ≥ 75 · **FAIR** ≥ 50 · **CRITICAL** en dessous de 50. (Couleurs du rapport HTML : vert ≥ 90, ambre ≥ 75, orange ≥ 50, rouge en dessous.)

## Rapports

Par défaut, les fichiers sont enregistrés dans `<votre Bureau>\Maintenance_Reports\Check Network` (votre vrai Bureau, même s'il est redirigé, par exemple vers OneDrive). Si le Bureau n'est pas utilisable, le script se replie sur `%LOCALAPPDATA%\Check-Network\Reports`, puis sur `%TEMP%\Check-Network`, et le signale. Avec `-OutputDir`, le dossier indiqué est utilisé tel quel et n'est jamais remplacé en silence. Si votre Bureau est synchronisé avec un service cloud, les rapports (qui contiennent des détails réseau, voir [Confidentialité](#confidentialité)) le sont aussi : choisissez un dossier hors de celui-ci avec `-OutputDir` si vous ne le souhaitez pas.

| Fichier | Contenu |
|---|---|
| `Network_Report_<aaaa-MM-jj_HH-mm>.html` | Rapport à thème sombre : anneaux de score, évolution du score sur les lancements précédents, alertes, sections repliables, recherche et filtre par statut en direct (dont un filtre et un compteur *Unverified*) |
| `Network_Report_<aaaa-MM-jj_HH-mm>.csv` | Tous les résultats, une ligne par vérification (`Categorie`, `Element`, `Valeur`, `Statut`, `SousScore`) |
| `Network_Report_<aaaa-MM-jj_HH-mm>.json` | Mêmes données pour les outils, et base de la comparaison du lancement suivant, de la référence de débit, du suivi de la MAC de la passerelle et du hash du fichier hosts |

Conservez quelques rapports JSON précédents : la comparaison, la référence de débit et la courbe du score les lisent.

**Étiquette machine.** Chaque rapport contient une ligne `System | Machine ID` : 16 caractères calculés par un hash à partir du GUID machine de Windows (un identifiant logiciel, aucun numéro de série matériel). C'est un identifiant **stable et pseudonyme**, pas anonyme : un même PC obtient toujours la même étiquette, donc deux de ses rapports peuvent être reliés entre eux (le GUID lui-même n'est jamais enregistré ni affiché). Elle garde l'historique correct quand un dossier est partagé ou synchronisé entre plusieurs PC : seuls les rapports **de ce PC** servent à la comparaison, à la référence de débit et à la courbe du score, et les rapports d'un autre PC sont ignorés (la section Comparison indique combien). Les rapports écrits avant la v5.10 n'ont pas d'étiquette et **ne peuvent être attribués à aucun PC** : ils ne servent donc jamais non plus, et le premier lancement après une mise à jour démarre un nouvel historique (pas de comparaison, `baseline building`), la section Comparison indiquant combien de rapports n'ont pas été utilisés. Si l'étiquette ne peut pas être lue, le lancement n'est comparé à aucun rapport du dossier. La ligne d'étiquette n'est jamais signalée comme un changement.

## Intégrations optionnelles (NextDNS, Block-Telemetry)

Aucune n'est requise. Si vous ne les utilisez pas, les lignes correspondantes affichent `INFO` et **ne baissent pas votre score**.

- **NextDNS** (client de bureau) : lorsqu'il est détecté, le script vérifie le service, le processus et la latence vers les serveurs NextDNS, puis **prouve** que votre DNS système passe réellement par NextDNS en interrogeant `test.nextdns.io` comme le ferait `curl` : la réponse indique le statut (`ok` / `unconfigured`), le transport (DoH / DoT / UDP non chiffré) et le serveur NextDNS qui a répondu. `unconfigured` est une erreur, un transport non chiffré une alerte, un test injoignable `UNKNOWN`. L'identifiant de votre profil est **masqué** partout où il apparaît dans les rapports (`fp…`), et une réponse qui n'est pas le JSON attendu est décrite par son type et sa taille, jamais recopiée. Il recherche aussi les fuites DNS (connexions DNS sur TCP 53 / 853, en IPv4 et IPv6, qui contournent NextDNS), les connexions vivantes vers des résolveurs DoH publics et les **réglages DoH des navigateurs** qui pointent ailleurs que vers NextDNS (affichés par nom d'hôte uniquement : jamais d'identifiants, de port, de chemin ni de paramètres). Le trafic UDP/53 lui-même n'est pas capturé par cet instantané, et le résultat le précise.
- **Block-Telemetry** (script compagnon) : lorsque son bloc est trouvé dans le fichier hosts, Check-Network compte les domaines qu'il contient et signale toute entrée non nulle à l'intérieur. Sans ce bloc, rien n'est signalé : le fichier est analysé de la même façon et son âge est affiché à titre d'information uniquement.

## Liste d'autorisation des racines de confiance

Si vous avez créé ou accepté volontairement un certificat racine (par exemple un **certificat auto-signé de signature de code** utilisé pour signer vos scripts), le script ne peut pas savoir qu'il est à vous et le signale comme certificat non standard. Déclarez-le dans un fichier texte nommé `Check-Network.trusted-roots.txt` **à côté du script** : une empreinte SHA-1 par ligne, `#` commence un commentaire, les deux-points et la casse n'ont pas d'importance.

```
AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12  # mon certificat de signature de code
```

La ligne d'alerte affiche l'empreinte complète et l'usage de la clé (EKU) à copier. Les racines autorisées sont ensuite signalées en info (« Locally trusted roots »). La correspondance se fait par **empreinte exacte** : un certificat qui imite le nom mais n'a pas la même empreinte reste signalé. Ce fichier est personnel : ne le publiez pas.

## Confidentialité

Le rapport contient des informations sur **votre machine** : noms de cartes, adresses IP, adresse MAC de votre passerelle, les noms de **tous les profils Wi-Fi enregistrés** (la vérification Wi-Fi History les liste), noms de processus avec leurs chemins de fichiers et ports, noms des certificats non standard, nom du serveur NextDNS qui a répondu, hash de votre fichier hosts et étiquette machine. Il est généré localement et n'est envoyé nulle part ; le rapport HTML ne fait aucune requête vers Internet. Avant de partager une capture d'écran ou un rapport publiquement, masquez ces informations, et gardez vos rapports et `Check-Network.trusted-roots.txt` hors de tout dépôt Git. Ajoutez à votre `.gitignore` :

```
Network_Report_*
Maintenance_Reports/
Check-Network.trusted-roots.txt
```

## Dépannage

<details>
<summary>La fenêtre s'ouvre puis se ferme aussitôt</summary>

Lancez le script depuis une fenêtre PowerShell déjà ouverte (`.\Check-Network.ps1`) pour voir l'éventuel message d'erreur, et vérifiez que la demande UAC a bien été acceptée.
</details>

<details>
<summary>Une vérification affiche <code>?</code> (UNKNOWN)</summary>

La vérification n'a pas pu s'exécuter : pas d'accès Internet, une commande Windows indisponible, un service qui répond de façon inattendue. La ligne en donne la raison. Elle coûte 3 points et abaisse la couverture, pour qu'un test qui n'a pas tourné ne puisse jamais passer pour un score parfait. Corrigez la cause (par exemple reconnectez-vous à Internet) et relancez.
</details>

<details>
<summary>« Active DNS » ou « DNS leak » affiche <code>?</code> alors que NextDNS est installé</summary>

La requête de preuve vers `test.nextdns.io` n'a pas renvoyé le JSON attendu (bloquée, délai dépassé, proxy). La ligne indique la raison : pour une réponse qui n'est pas du JSON, son type et sa taille (son contenu n'est jamais recopié dans le rapport) ; pour un JSON inattendu, les noms des champs reçus. Vous pouvez vérifier à la main avec `curl.exe -sL https://test.nextdns.io` (masquez la valeur `profile`, votre IP publique et le nom de l'appareil avant de partager la sortie).
</details>

<details>
<summary>Le débit affiché est très faible, ou « baseline building »</summary>

Les trois premiers lancements après l'installation du script n'ont pas encore d'historique : des seuils fixes s'appliquent (« baseline building (n/3 earlier runs) »). Ensuite le verdict est relatif à votre propre médiane. Si un résultat paraît faux, relancez le script sans autre usage de la connexion : l'upload en particulier varie d'environ 20 % d'un lancement à l'autre sur la même ligne, c'est pourquoi il prend la médiane de trois passes et tolère davantage que le download. Un débit très bas accompagné d'un message « unexpected payload size » signifie qu'un proxy ou un portail captif a répondu à la place du serveur de test.
</details>

<details>
<summary>« Discarded packets » affiche un nombre non nul</summary>

Quelques paquets écartés sont purement informatifs et n'affectent pas votre score. Le compteur est cumulatif depuis le dernier démarrage ou la dernière réinitialisation de la carte (ou de son pilote), et il peut monter par rafales lors d'un trafic intense, y compris pendant le test de débit du script. Lisez les chiffres *this run* et *speed test* plutôt que le total. Les vraies trames corrompues sont signalées séparément sur la ligne **Errors**.

Si le chiffre est élevé (alerte), ou s'il augmente en continu alors que le trafic est quasi nul, vérifiez le pilote réseau : un pilote récemment mis à jour, surtout installé par un outil tiers de mise à jour de pilotes, peut changer le comportement d'une carte réseau. Revenir à la version précédente puis mesurer à nouveau permet de le confirmer. Un câble défectueux se manifesterait plutôt par des **erreurs** de paquets et une liaison négociée sous 1 Gbps.
</details>

<details>
<summary>Alerte sur un serveur DNS public</summary>

Le script ne connaît que les résolveurs publics les plus courants. Si l'adresse est celle de votre fournisseur d'accès ou d'un serveur choisi volontairement, l'alerte est simplement informative.
</details>

<details>
<summary>« LLMNR » est signalé en alerte</summary>

LLMNR est activé par défaut dans Windows. C'est un mécanisme de repli de résolution de noms qui peut être usurpé sur un réseau partagé. Si vous n'en avez pas besoin, désactivez-le avec la stratégie « Désactiver la résolution de noms multidiffusion » (valeur de registre `EnableMulticast = 0` sous `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`) ; la vérification affiche alors « Disabled by policy ».
</details>

<details>
<summary>Un certificat racine est signalé (« Non-standard cert. »)</summary>

La racine n'est ni dans la liste de confiance de Microsoft ni parmi les racines historiques de Microsoft. Les entreprises, les écoles et certains logiciels de sécurité installent leurs propres racines, et les développeurs en créent d'auto-signées. Vérifiez l'émetteur et l'empreinte affichés sur la ligne ; si le certificat est le vôtre, ajoutez son empreinte à la [liste d'autorisation](#liste-dautorisation-des-racines-de-confiance). Ce n'est un problème que si vous ne le reconnaissez pas.
</details>

<details>
<summary>Un programme apparaît sous « Exposed » ou dans la liste des connexions sortantes</summary>

Les programmes tiers signés qui écoutent sur le réseau (un lecteur de musique, un lanceur de jeux, un outil de bureau à distance) sont listés en info avec leur éditeur : c'est une vue de ce qui est joignable, pas une alerte. Une alerte signifie que l'exécutable n'est pas signé ou a été modifié, ou qu'il se trouve dans un dossier modifiable par l'utilisateur.
</details>

<details>
<summary>PowerShell 7 : le CSV affiche des caractères étranges dans Excel</summary>

Mettez le script à jour : les exports sont écrits en UTF-8 **avec** BOM sur les deux éditions de PowerShell. Les anciennes versions les écrivaient sans BOM sous PowerShell 7, ce qu'Excel sous Windows lit de travers.
</details>

<details>
<summary>« No previous report found » ou « baseline building » alors que ce n'est pas le premier lancement</summary>

L'historique est lu **par dossier de rapports**. Vous avez probablement utilisé un autre `-OutputDir` (ou le dossier par défaut a changé parce que le Bureau n'était pas utilisable), ou le dossier a été vidé, ou ses rapports viennent d'un autre PC ou ont été écrits avant la v5.10 (sans étiquette machine) : ils ne sont pas utilisés, et la section Comparison indique combien.
</details>

<details>
<summary>« N report(s) without a machine tag (older format) were not used »</summary>

Attendu au premier lancement après une mise à jour depuis une version antérieure à la v5.10 : les anciens rapports n'ont pas d'étiquette machine et ne peuvent pas être attribués à ce PC, ils ne sont donc pas utilisés. Les rapports écrits à partir de maintenant portent l'étiquette, et dès que ce PC a un rapport à lui la ligne n'apparaît plus. Les anciens rapports peuvent rester dans le dossier ou être supprimés : ils sont simplement ignorés.
</details>

<details>
<summary>« Report folder: the folder cannot be created or written »</summary>

Le chemin donné avec `-OutputDir` est invalide, en lecture seule, ou vous n'avez pas le droit d'y écrire. Le script s'arrête au lieu d'écrire les rapports ailleurs. Vérifiez le chemin (guillemets autour d'un chemin contenant des espaces) et ses permissions.
</details>

<details>
<summary>Les symboles s'affichent en carrés ou les cadres sont décalés</summary>

Utilisez Windows Terminal, ou une police de console qui gère les caractères de cadre (Consolas, Cascadia Mono).
</details>

---

## Journal des modifications

L'historique complet, avec chaque correction et chaque ajout, se trouve dans l'en-tête de `Check-Network.ps1`. Résumé :

| Version | Points marquants |
|---|---|
| **5.10.3** | `-OutputDir` ; étiquette machine (pseudonyme) pour ne jamais comparer avec les rapports d'un autre PC ou sans étiquette ; l'en-tête HTML affiche la version de Windows détectée ; adresses DoH réduites à leur nom d'hôte ; réponses NextDNS non JSON jamais recopiées ; « même réseau » IPv6 d'après les vraies longueurs de préfixe et les routes on-link ; purge désactivée par défaut ; rapport HTML sans requête externe ; aucune donnée personnelle dans le code source |
| **5.8.2** | Test d'upload : médiane de 3 passes et tolérance plus large (OK à partir de 50 % de votre médiane) |
| **5.8.1** | PowerShell 7 : plus d'avertissement `-NoTypeInformation` ; exports CSV / JSON / HTML en UTF-8 avec BOM sur les deux éditions ; un export qui échoue est maintenant signalé |
| **5.8** | Comparaison par valeur avec clés stables, vérifications disparues listées, rapports partiels jamais utilisés comme base ; domaines d'hébergement partagé et de tunnel dans le cache DNS ; ports de type backdoor jugés avec l'identité du processus ; processus Defender gérés |
| **5.7 / 5.7.1** | Identité des processus (chemin réel + signature Authenticode) ; preuve active de NextDNS via `test.nextdns.io` ; vraie analyse de fuite / contournement DNS (TCP 53 / 853, résolveurs DoH publics, réglages DoH des navigateurs, LLMNR) ; DNS IPv6 classé sans liste de fournisseurs |
| **5.6 / 5.6.1** | Redirections et hash d'intégrité du fichier hosts ; certificats racines comparés à la liste de confiance de Microsoft (deux magasins) avec liste d'autorisation par empreinte ; suivi de la MAC de la passerelle ; accès à Internet prouvé sans DNS ; correctifs pour Windows PowerShell 5.1 |
| **5.5 / 5.5.1** | Latence de la passerelle en ICMP avec gigue ; test de débit en flux réaliste avec référence relative à votre propre médiane ; mesures de latence par médiane ; latence DNS hors cache et détection du détournement NXDOMAIN |
| **5.4** | Nouveau statut `UNKNOWN`, indice de couverture, plafonds de pénalité par catégorie, score global qui ne peut plus masquer une zone faible |
| **5.3 / 5.3.1** | Corrections de fiabilité : élévation, choix de la route par défaut, statut d'authentification Wi-Fi, lignes de comparaison comptées deux fois, HTML en `-Silent`, notification de bureau ; nouvel ensemble de tests internes |
| **5.2** | Première version décrite par le README précédent |
