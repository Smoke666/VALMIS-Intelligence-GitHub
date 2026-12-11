# VALMIS Intelligence
Tableau de bord HTTP auto-hébergé. Sources originales adaptées, schémas SQLite et démonstration synthétique. Les modules avancés sont conservés en texte de référence, non exécutables par défaut.

## Démonstration locale
Python 3 et PHP 8.4 avec PDO SQLite. Exécuter `python3 examples/demo.py`, définir `VALMIS_PASSWORD` dans le shell (mot de passe unique de 16 caractères minimum), puis `php -S 127.0.0.1:8080 -t public`. Ouvrir http://127.0.0.1:8080/admin/intelligence.php avec le compte admin. Authentification Basic réservée à la boucle locale ; TLS indispensable à distance. Docker : copier `.env.example` vers `.env`, définir le mot de passe, vérifier la lecture du runtime par UID 33, puis `docker compose up --build`.

## Collecte
Le collecteur snapshot accepte le format WebStation original séparé par des points-virgules. Variables : `VALMIS_LOGDIR`, `VALMIS_STATE`, `VALMIS_PORTALS` (JSON). Tester sur un répertoire isolé. Collecte incrémentale, GeoIP réel et modules avancés non validés en déploiement autonome. Aucun changement de pare-feu automatique.

## Publication
Candidat à la distribution, non validé pour production. Confirmer les licences et la provenance GeoJSON avant publication. Voir docs/review.md.
