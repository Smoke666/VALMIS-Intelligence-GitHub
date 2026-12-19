<?php
declare(strict_types=1);
require __DIR__ . '/../../app/bootstrap.php';
require_admin();
header('Cache-Control: no-store');
$geoipCsrf = csrf();
?>
<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GeoIP · Administration Valmis</title>
<link rel="stylesheet" href="/assets/style.css"><link rel="stylesheet" href="/assets/admin-v22.css">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<link rel="stylesheet" href="/assets/valmis-geoip-page.css"><link rel="stylesheet" href="/assets/valmis-glass.css"><link rel="stylesheet" href="/assets/valmis-csp.css"></head><body class="vg-admin">
<main data-csrf="<?= e($geoipCsrf) ?>">
<p><a href="/admin/index.php">← Administration</a> · <a href="/admin/threatmap.php">Threat Map</a></p>
<h1>🌍 GeoIP</h1><p>Recherche d'adresses IP publiques via GeoDataTool ODS sur Equinoxe.</p>
<section class="panel"><form id="search-form" class="controls"><input id="ip" required placeholder="Adresse IPv4 ou IPv6 (ex. 8.8.8.8)" aria-label="Adresse IP"><button id="search" type="submit">Rechercher</button></form><p id="error" role="alert"></p></section>
<section class="panel" id="investigations"><h2>DNS · RDAP · ASN</h2>
<p>Résolution de domaine, informations RDAP et statistiques ASN de l’historique GeoDataTool.</p>
<form id="domain-form" class="controls"><input id="domain-target" required placeholder="Domaine (ex. example.org)" aria-label="Domaine"><button type="submit">Rechercher DNS</button></form>
<form id="rdap-form" class="controls vg-geoip-mt12"><input id="rdap-target" required placeholder="Domaine ou IP publique" aria-label="Cible RDAP"><button type="submit">Rechercher RDAP</button></form>
<div class="controls vg-geoip-mt12"><button type="button" id="asn-summary">Statistiques ASN</button><button type="button" id="enrich-ip">Enrichir l’IP saisie</button></div>
<p id="extra-error" role="alert" class="vg-geoip-error"></p>
<pre id="extra-output" class="vg-geoip-output" aria-live="polite">Sélectionne une recherche.</pre>
<p><small>ASN : statistiques des recherches enregistrées, pas un annuaire ASN mondial. DNS/RDAP peuvent utiliser des services externes selon la configuration de GeoDataTool.</small></p></section>
<section class="panel"><h2>Résultat</h2><div class="facts" id="facts"><p>Effectue une recherche pour afficher les données.</p></div></section>
<section class="panel"><h2>Localisation approximative</h2><div id="map"></div><p><small>La géolocalisation IP est indicative. Elle ne désigne pas nécessairement l'emplacement réel de l'équipement.</small></p></section>
<section class="panel"><h2>Historique des recherches</h2><button id="refresh-history" type="button">Actualiser l'historique</button><div class="vg-geoip-scroll"><table><thead><tr><th>Date</th><th>IP</th><th>Pays</th><th>ASN</th></tr></thead><tbody id="history"></tbody></table></div></section>
</main><script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script><script src="/assets/valmis-network-tools.js"></script></body></html>
