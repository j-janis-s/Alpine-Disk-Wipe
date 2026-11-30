**Disk Wipe Station 1.9.9**  
\## Dependencies and credits  
This software uses nwipe as an external disk wiping engine.  
nwipe is licensed under the GNU General Public License v2.0.  
Official repository:  
[https://github.com/martijnvanbrummelen/nwipe](https://github.com/martijnvanbrummelen/nwipe "https://github.com/martijnvanbrummelen/nwipe")  
   
**Vocabulaire canonique**  
La station utilise désormais les mêmes niveaux partout :  
- `PURGE` : sanitisation native du support lorsque la méthode retenue couvre les zones prévues par le mécanisme matériel ;  
- `CLEAR` : écrasement logiciel vérifié des adresses logiques accessibles ;  
- `REFUS` : aucune méthode automatique suffisamment sûre n'est autorisée dans les conditions présentes.  
Le niveau est séparé du type et de la méthode. Exemple : `PURGE` / `Commande native du support` / `ATA Sanitize - Block Erase`.  
**Politique**  
- HDD confirmé : nwipe DoD Short, 3 passes, vérification finale, niveau `CLEAR`.  
- SSD SATA/ATA : ATA Sanitize Block Erase si annoncé et accessible, niveau `PURGE`.  
- SSD NVMe : NVMe Sanitize, priorité Block Erase, puis Overwrite, puis Crypto Erase, niveau `PURGE`.  
- SSD/flash dont la purge native n'est pas accessible : `REFUS` en mode réel.  
- Type indéterminé : `REFUS`.  
**Rapports V1.9.9**  
Le certificat PDF est synthétique : identité du support, niveau, type de méthode, méthode, horodatages, durée, résultat et preuve finale.  
Le rapport station PDF est détaillé : classification, interface native, connexion, topologie, capacités détectées, justification de la méthode, code retour, preuve finale du contrôleur et références des preuves brutes.  
Le bilan TXT contient l'état SMART avant et après. Les deux sorties SMART brutes sont archivées séparément, avec le journal brut de sanitisation. Un succès natif n'est pas déduit du seul code retour : le statut final du contrôleur est conservé comme preuve.  
**Dépendances Alpine**  
```  
apk add python3 smartmontools nwipe util-linux hdparm nvme-cli  
   
```  
`nvme-cli` n'est requis que pour NVMe. `hdparm` est requis pour ATA/SATA natif.  
**Mise à niveau**  
La configuration existante `config_version: 9` reste compatible. Il n'est pas nécessaire de reconfigurer la station.  
**Test recommandé**  
```  
python3 disk_wipe.py --check  
 python3 disk_wipe.py --dry-run  
   
```  
Le dry-run reste strictement non destructif. Toute opération réelle reste soumise aux protections système, au verrouillage, à la revalidation d'identité et à la confirmation opérateur.  
**V1.9.9 — nettoyage post-sanitisation**  
Après une sanitisation réussie, la station :  
1. revalide une nouvelle fois l'identité et les protections du support ;  
2. exécute `sgdisk --zap-all` sur ce même support ;  
3. demande au noyau de relire la table de partitions lorsque `blockdev` est disponible ;  
4. vérifie avec `lsblk` qu'aucune partition n'est encore visible ;  
5. archive un journal `partition_cleanup_*.log` et ajoute le résultat au bilan factuel.  
Cette étape n'est jamais lancée si la sanitisation principale a échoué.  
   
 `sgdisk` est désormais une dépendance vérifiée par `--check`.  
**V1.9.9 — moteur de sélection par capacités**  
Pour un SSD SATA/ATA, la station ne choisit plus une méthode uniquement à partir  
   
 du type de média. Elle descend une chaîne de capacités :  
1. ATA Sanitize Block Erase si annoncé et si `sanitize-status` traverse la connexion ;  
2. ATA Enhanced Security Erase si annoncé, état Security sain et liaison SATA/ATA directe ;  
3. ATA Security Erase dans les mêmes conditions ;  
4. sinon `nwipe` DoD Short, 3 passes, `verify=last`, classé **CLEAR**.  
Le fallback `nwipe` sur SSD est volontairement décrit comme un écrasement LBA :  
   
 il ne prétend pas couvrir les zones internes non adressables, le remappage ou le  
   
 wear-leveling.  
Par sécurité, ATA Security Erase n'est PAS automatisé à travers un pont USB :  
   
 poser un mot de passe ATA puis perdre le passage de la commande ERASE pourrait  
   
 laisser le support verrouillé. Via USB, la V1.9.9 descend donc vers le fallback  
   
 `nwipe` si ATA Sanitize n'est pas utilisable.  
Après tout succès certifié, la revalidation de cible puis `sgdisk --zap-all`  
   
 restent exécutés comme en V1.9.5.  
   
 \n\n## Mode multi-disques (V1.9.9)\n\nLe mode multi conserve le comportement mono-disque par défaut et ajoute :\n\n    python3 disk_wipe.py --multi\n    python3 disk_wipe.py --multi --dry-run\n\nAprès le lancement, branchez les supports un par un. Chaque nouveau support valide est réservé avec son verrou et son identité stable. Appuyez sur Entrée après la dernière réservation. Le lot est récapitulé puis une confirmation unique `CONFIRMER` est demandée.\n\nEn mode réel, toutes les cibles sont revalidées avant le départ puis chaque worker revalide encore sa propre cible. Les opérations sont lancées en parallèle et un échec n'interrompt pas les autres supports. Les rapports, SMART, certificats, bilans et journaux restent indépendants par support.\n\nEn `--multi --dry-run`, aucune commande destructive n'est appelée.\n  
**V1.9.9**  
Le mode `--multi` dispose désormais d'un tableau de bord dynamique unique. Les supports actifs conservent un suivi détaillé; lorsqu'un support termine, son bloc devient une ligne récapitulative persistante (RÉUSSI/ÉCHEC) jusqu'à la fin du lot.  
**V1.9.9 — administration centrale et archivage Nextcloud**  
`setup_machine.py` devient le point d'administration de la station :  
- protections machine obligatoires ;  
- configuration Nextcloud ;  
- test de connexion ;  
- renvoi manuel des archives locales en attente ;  
- affichage de la configuration.  
Nextcloud utilise WebDAV directement avec `curl`. Le mot de passe d'application  
   
 n'est pas écrit dans `machine.json` : il est stocké dans  
   
 `/etc/disk-wipe/nextcloud.secret` avec permissions 0600.  
Flux documentaire :  
1. création des preuves pendant l'opération ;  
2. nettoyage post-sanitisation ;  
3. ajout du fichier Infos au dossier d'opération ;  
4. upload de tous les fichiers vers Nextcloud ;  
5. contrôle HTTP de présence ;  
6. suppression de la copie locale si l'envoi est validé.  
Si Nextcloud est inaccessible, le dossier complet est déplacé vers  
   
 `/var/lib/disk-wipe/en_attente/`. La sanitisation reste réussie : seul l'état  
   
 d'archivage est dégradé.  
La durée affichée dans le tableau de bord multi est maintenant figée au moment  
   
 où chaque worker termine.  
**Extension SATA / supports présents**  
Cette variante ajoute `--present` sans modifier les moteurs de sanitisation.  
- `python3 disk_wipe.py --present` : sélection d'un support éligible déjà présent.  
- `python3 disk_wipe.py --present --multi` : réserve tous les supports déjà présents et éligibles, puis réutilise le moteur multi-disques parallèle existant.  
- Les supports protégés par `machine.json` ou utilisés par le système sont exclus.  
- Une identité SERIAL/WWN stable reste obligatoire.  
- Chaque cible est verrouillée et revalidée lors de la réservation puis avant l'effacement.  
- Utiliser `--dry-run` pour la validation initiale.  
