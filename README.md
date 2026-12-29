# Mes cours

Page qui affiche un dossier partagé de Nuage (Nextcloud, apps.education.fr) sans passer par le portail académique.

- Rien n'est copié : `api.php` lit les fichiers dans Nuage au moment où on les ouvre.
- Un dossier entier se télécharge en zip, fabriqué au fil de la lecture (avec le filtre PDF ou TeX choisi).
- Déverrouillage d'un ordinateur : QR code à scanner avec un téléphone déjà autorisé, ou mot de passe du partage. Reverrouillage après une heure sans activité.
- Le lien du partage est enregistré hors du site, dans `~/cours-data/lien.json`. Le mot de passe n'est jamais enregistré en clair : il est chiffré avec un jeton que seul l'appareil possède.
- Les dossiers `(Admin)`, les fichiers cachés et les fichiers de travail de LaTeX ne sont jamais affichés ni servis.
- Pour repartir de zéro : supprimer `~/cours-data`.

Police Plus Jakarta Sans (licence OFL), icônes Phosphor (MIT), qrcode.js (MIT).
