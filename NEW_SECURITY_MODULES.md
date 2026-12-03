# CyberShield - New Security Modules

Three authenticated Flask pages were added:
- `/phishing-detection`: rule-based screening of pasted email text/URLs.
- `/malware-scanner`: static upload screening (10 MB cap); flagged files are stored privately under `instance/quarantine/`. Files are never executed.
- `/system-recovery`: backup/restore demonstration limited to `instance/recovery_workspace/demo_app_config.txt`; backups are stored in `instance/recovery_backups/`.

## Run
1. Activate your existing virtual environment.
2. Install the existing project dependencies from `dependencies.txt` if not already installed.
3. Start using your existing command (`python main.py`, if that is how you currently launch the project).
4. Log in and use the new **AI Protection** sidebar links.

## Important limitations
These are safe demonstration modules using transparent heuristic/static checks. They are not trained phishing or malware ML classifiers, and a clean scan is not a guarantee of safety. For a production deployment, add a curated labeled dataset, model evaluation, malware-analysis sandbox, CSRF protection, strict access control, and antivirus/threat-intelligence integration. Recovery intentionally does not modify operating-system files.
