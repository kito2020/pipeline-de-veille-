# Pipeline de veille cyber

Le script collecte les publications récentes de flux RSS et les ajouts au catalogue officiel CISA KEV, filtre les éléments de la fenêtre temporelle configurée et envoie les alertes sur Discord ou Slack. Les éléments envoyés sont mémorisés dans `seen.json`.

## Exécution locale

```bash
python -m pip install -r requirements.txt
python monitor.py
```

Sans `WEBHOOK_URL`, le programme affiche les alertes en mode simulation. Pour envoyer les alertes, définir `WEBHOOK_URL` avec l'URL du webhook Discord ou Slack. La détection du format Slack est automatique pour les URL `hooks.slack.com`; `WEBHOOK_TYPE=discord` ou `WEBHOOK_TYPE=slack` permet de la forcer.

Les variables `WINDOW_HOURS` (24 par défaut), `KEYWORDS` (liste séparée par des virgules), `STATE_FILE` et `LOG_LEVEL` peuvent modifier le comportement.

## GitHub Actions

Le workflow `.github/workflows/veille.yml` s'exécute chaque heure et peut aussi être lancé depuis l'onglet **Actions** avec **Run workflow**. Ajouter un secret de dépôt nommé `WEBHOOK_URL` dans **Settings → Secrets and variables → Actions**. Sans ce secret, le workflow reste en mode simulation.

Le workflow met à jour `seen.json` dans le dépôt après l'exécution. Vérifier dans **Settings → Actions → General → Workflow permissions** que les workflows disposent de l'autorisation **Read and write permissions**. GitHub peut retarder les exécutions planifiées en période de forte charge.

## Sources

- CERT-FR : `https://cert.cyber.gouv.fr/actualite/feed/`
- Sekoia : `https://www.sekoia.com/blog/rss.xml`
- Synacktiv : `https://www.synacktiv.com/en/feed/lastblog.xml`
- Unit 42 : `https://unit42.paloaltonetworks.com/feed/`
- Google Project Zero : `https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss`
- CISA KEV JSON : `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

Les flux qui ne fournissent pas de date de publication exploitable sont ignorés, car leur fraîcheur ne peut pas être vérifiée. Le catalogue CISA indique uniquement une date d'ajout; pour la date de cutoff, les entrées de ce jour sont incluses.
