Investigation Numérique Windows (DFIR) — Analyse Mémoire & Artefacts





1. Contexte & Objectifs de l'Investigation

Ce laboratoire simule une réponse à incident et une investigation forensique (DFIR) sur un poste de travail Windows compromis. L'objectif est de préserver les preuves volatiles, d'identifier les mécanismes d'exécution malveillante et de persistance en mémoire vive (RAM), puis de traduire les indicateurs découverts en règles de détection proactives pour un environnement SOC (Microsoft Sentinel / Defender XDR / SIEM).
Objectifs techniques :
• Réaliser une acquisition mémoire à chaud sans altérer l'intégrité des preuves.
• Garantir la chaîne de conservation (Chain of Custody) par empreinte cryptographique SHA-256.
• Analyser le dump mémoire avec Volatility 3 pour détecter les processus cachés, les commandes PowerShell encodées en Base64 et les clés de persistance.
• Cartographier les TTPs selon la matrice MITRE ATT&CK et produire des règles de détection KQL et Sigma.

2. Architecture & Outils Utilisés


Phase Forensique (NIST SP 800-86)	Outil / Technologie	Rôle dans l'investigation
Acquisition volatile
	WinPmem64	Extraction complète de la mémoire physique (.raw / .mem)
Intégrité & Conservation
	Get-FileHash (SHA-256)	Scellement cryptographique de l'image mémoire et des artefacts
Analyse Mémoire (RAM)
	Volatility 3 (Python 3)	Inspection des processus, lignes de commande, réseau et Registre
Threat Hunting & SIEM
	KQL & Sigma	Rédaction de règles de détection comportementale reproductibles

2. Architecture & Outils UtilisésExport to Sheets

3. Déroulement de l'Investigation


Étape 1 — Acquisition à chaud & Chaîne de conservation

Acquisition de la mémoire vive depuis un support externe afin de limiter l'empreinte sur le système cible, suivie du calcul immédiat de l'empreinte SHA-256 :
powershell
winpmem_mini_x64_rc2.exe physmem.raw
Get-FileHash -Path .\physmem.raw -Algorithm SHA256
Use code with caution.

Étape 2 — Analyse des processus & détection PowerShell obfusqué

Reconstruction de l'arborescence des processus et extraction des arguments d'exécution pour repérer les comportements anormaux (processus parents/enfants incohérents, fenêtres masquées -WindowStyle Hidden, charges utiles encodées -EncodedCommand) :
bash
python3 vol.py -f physmem.raw windows.pstree
python3 vol.py -f physmem.raw windows.cmdline
Use code with caution.
• Constat : Identification d'une exécution powershell.exe lancée avec un paramètre Base64 caché, décodée pour révéler le téléchargement d'un second stage et la mise en place d'une persistance.

Étape 3 — Analyse réseau & recherche de persistance (Registre)

Vérification des connexions actives au moment de l'incident et inspection des ruches du Registre Windows en mémoire (Run / RunOnce) :
bash
python3 vol.py -f physmem.raw windows.netscan
python3 vol.py -f physmem.raw windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
Use code with caution.

4. Cartographie MITRE ATT&CK


Tactique	Technique	ID MITRE	Preuve Forensique Observée
Execution
	Command and Scripting Interpreter: PowerShell	T1059.001	Exécution de powershell.exe avec charge utile Base64
Defense Evasion
	Obfuscated Files or Information	T1027	Encodage Base64 et masquage de fenêtre (-w hidden)
Persistence
	Boot or Logon Autostart Execution: Registry Run Keys	T1547.001	Ajout d'une entrée malveillante dans CurrentVersion\Run
Command & Control
	Application Layer Protocol: Web Protocols	T1071.001	Socket sortant identifié via windows.netscan

4. Cartographie MITRE ATT&CKExport to Sheets

5. Règles de Détection (Blue Team / SOC)


Requête KQL (Microsoft Defender XDR / Microsoft Sentinel)

kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "powershell.exe"
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-w hidden", "-WindowStyle Hidden", "FromBase64String")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
| order by Timestamp desc
Use code with caution.

Règle Sigma (Générique SIEM)

yaml
title: Exécution PowerShell Obfusquée avec Fenêtre Masquée
id: 8f3b2c1a-4d5e-4a9b-8c7d-1e2f3a4b5c6d
status: experimental
description: Détecte l'utilisation de paramètres d'encodage Base64 et de masquage de fenêtre sous PowerShell.
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        Image|endswith: '\powershell.exe'
    selection_cli:
        CommandLine|contains|all:
            - '-enc'
            - 'hidden'
    condition: selection_img and selection_cli
falsepositives:
    - Scripts d'administration légitimes fortement obfusqués
level: high
Use code with caution.

6. Remédiation & Recommandations (ISO/IEC 27035)

1. Confinement immédiat : Isolation réseau du poste compromis via EDR et révocation des jetons de session de l'utilisateur affecté.
2. Éradication : Suppression de la clé de persistance dans le Registre et nettoyage des artefacts binaires associés.
3. Durcissement (Hardening) :
	• Activation de PowerShell Script Block Logging (Event ID 4104) et de AMSI.
	• Restriction de l'exécution PowerShell via AppLocker / WDAC (Constrained Language Mode).
	• Déploiement des règles KQL/Sigma ci-dessus en alerte haute priorité dans le SIEM.

Structure du Dépôt

Show Code
Download diagram SVG
Auteur : Josué Koué Dourwé — Analyste SOC / Blue Team & GRC
