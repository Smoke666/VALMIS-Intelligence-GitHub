<?php
require_once __DIR__.'/../../app/bootstrap.php';
require_admin();

header('Cache-Control: no-store, private');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');

session_write_close();
?>
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Valmis Intelligence — Web SOC</title>
<link rel="stylesheet" href="/assets/style.css">
<link rel="stylesheet" href="/assets/admin-v22.css">
<link rel="stylesheet" href="/assets/valmis-glass.css">
<link rel="stylesheet" href="/assets/valmis-intelligence.css?v=64f603d17358">
<script src="/assets/valmis-intelligence.js?v=reverse-proxy-integration" defer></script>






<!-- VALMIS_HTTP_TELEMETRY -->
<link rel="stylesheet"
      href="/assets/valmis-http-telemetry.css?classification=1">
<script defer
        src="/assets/valmis-http-telemetry.js?classification=1"></script>

</head>
<body class="vg-admin">
<div class="admin-shell">

<aside class="admin-sidebar">
<a class="admin-logo" href="/admin/index.php">VALMIS</a>
<p class="admin-side-label">INTELLIGENCE PLATFORM</p>
<a class="admin-nav active" href="#overview">SOC Overview</a>
<a class="admin-nav" href="#map">Threat Map</a>
<a class="admin-nav" href="#timeline">Timeline</a>
<a class="admin-nav" href="#clients">IP Intelligence</a>
<a class="admin-nav" href="#networks">ASN Intelligence</a>
<a class="admin-nav" href="#events">HTTP Events</a>
<a class="admin-nav" href="#seo">SEO Intelligence</a>
<a class="admin-nav" href="#health">Infrastructure Health</a>

<p class="admin-side-label">OUTILS EXISTANTS</p>
<a class="admin-nav" href="/admin/threatmap.php">Threat Map ODS</a>
<a class="admin-nav" href="/admin/geoip.php">GeoIP</a>
<a class="admin-nav" href="/admin/index.php">Administration</a>
<a class="admin-nav" href="/admin/logout.php">Déconnexion</a>
</aside>

<main class="admin-main vi-main">

<header id="overview" class="vi-header">
<div>
<p class="vi-eyebrow">SECURITY OPERATIONS CENTER</p>
<h1>VALMIS / INTELLIGENCE</h1>
<p>HTTP Security · Geo Intelligence · SEO Analytics</p>
</div>
<div class="vi-live" id="vi-state">Chargement</div>
</header>

<form id="vi-filters" class="vi-panel vi-filters">

<label>Période
<select name="period">
<option value="1h">1 heure</option>
<option value="6h">6 heures</option>
<option value="24h">24 heures</option>
<option value="7d" selected>7 jours</option>
<option value="30d">30 jours</option>
</select>
</label>

<label>Adresse IP
<input name="ip" placeholder="IPv4 / IPv6" maxlength="45">
</label>

<label>Pays
<select name="country" id="vi-country">
<option value="">Tous les pays</option>
</select>
</label>

<label>ASN
<input name="asn" placeholder="Numéro ASN" maxlength="10">
</label>

<label>Organisation
<input name="organization" placeholder="Organisation réseau" maxlength="100">
</label>

<label>Protocole IP
<select name="version">
<option value="">IPv4 + IPv6</option>
<option value="4">IPv4</option>
<option value="6">IPv6</option>
</select>
</label>

<label>HTTP
<select name="status">
<option value="">Tous les codes</option>
<option>200</option><option>301</option>
<option>302</option><option>400</option>
<option>401</option><option>403</option>
<option>404</option><option>405</option>
<option>429</option><option>500</option>
<option>503</option>
</select>
</label>

<label>Méthode
<select name="method">
<option value="">Toutes</option>
<option>GET</option><option>POST</option>
<option>HEAD</option><option>OPTIONS</option>
<option>PUT</option><option>DELETE</option>
<option>TRACE</option><option>TRACK</option>
</select>
</label>

<div class="vi-actions">
<button type="submit">Appliquer</button>
    <button type="button" id="vs-global-period">
        Retour a la periode globale
    </button>
    <span id="vs-active-period"></span>
<button type="button" id="vi-reset">Réinitialiser</button>
<label class="vi-check">
<input type="checkbox" id="vi-auto" checked>
Auto 30 s
</label>
</div>

</form>

<div class="vi-kpis">
<?php foreach ([
    'requests'=>'Requêtes HTTP',
    'ips'=>'IP distinctes',
    'countries'=>'Pays',
    'networks'=>'Réseaux ASN',
    'denied'=>'HTTP 403',
    'missing'=>'HTTP 404',
    'limited'=>'HTTP 429',
    'login'=>'Login POST'
] as $key=>$label): ?>
<div class="vi-panel vi-kpi">
<span><?=e($label)?></span>
<strong id="vi-kpi-<?=e($key)?>">—</strong>
</div>
<?php endforeach; ?>
</div>

<!-- VALMIS_SOC_VISUAL_ENGINE -->
<section id="vi-visual-console" class="vs-console">

<div class="vs-console-header">
    <div>
        <span class="vs-eyebrow">GLOBAL OPERATIONS</span>
        <h2>Web Traffic Command Center</h2>
    </div>

    <div class="vs-toolbar">
        <label>
            <input type="checkbox" id="vs-flows" checked>
            Flux
        </label>
        <label>
            <input type="checkbox" id="vs-animation" checked>
            Animation
        </label>
        <button type="button" id="vs-fullscreen">
            Plein écran
        </button>
    </div>
</div>

<div class="vs-workspace">

<section id="map" class="vi-panel">
<div class="vi-section-head">
<div>
<h2>Global Web Traffic</h2>
<p>Localisation approximative des sources HTTP</p>
</div>
<div class="vi-actions">
<select id="vi-map-mode">
<option value="requests">Volume HTTP</option>
<option value="ips">IP distinctes</option>
</select>
<button type="button" id="vi-zoom-in">+</button>
<button type="button" id="vi-zoom-out">−</button>
<button type="button" id="vi-map-reset">Monde</button>
</div>
</div>
<div class="vi-map-wrap">
<canvas id="vi-map" aria-label="Carte du trafic HTTP"></canvas>
<div id="vi-map-info">Survoler un marqueur</div>
</div>
<div class="vi-legend">
<span class="vs-green">● Trafic observé</span>
<span class="vi-orange">● HTTP 429 observé</span>
<span class="vi-red">● HTTP 403 observé</span>
</div>
<p class="vi-muted">
Une réponse 403 ou 429 ne prouve pas une attaque.
IP Geolocation by <a href="https://db-ip.com/" rel="noreferrer">DB-IP</a>.
</p>
</section>


<aside class="vs-stream">
<!-- VALMIS_SOC_INVESTIGATION_PANEL -->
<div id="vs-investigation-dock"></div>




<!-- VALMIS_INSPECTOR_RIGHT -->
<div id="vs-legacy-inspection" hidden>
<section class="vs-http-detail">
    <h3>HTTP INSPECTION</h3>
    <p id="vs-http-detail-content">
        Selectionner une requete HTTP.
    </p>
</section>
</div>
<section id="vs-http-telemetry" hidden>
    <h3>HTTP REQUEST INSPECTOR</h3>
    <p>Requetes recentes de l'adresse IP selectionnee.</p>
    <button type="button" id="vht-refresh">
        Actualiser
    </button>
    <p id="vht-status"></p>
    <div id="vht-rows"></div>
    <pre id="vht-detail"></pre>
</section>


<div class="vs-stream-header">
    <span class="vs-eyebrow">EVENT STREAM</span>
    <h2>Flux HTTP</h2>
    <p id="vs-stream-count">Chargement...</p>
    <input id="vs-search"
           type="search"
           maxlength="100"
           placeholder="IP, pays, route, ASN...">

    <select id="vs-stream-filter">
        <option value="all">Tous les événements</option>
        <option value="success">HTTP 2xx / 3xx</option>
        <option value="errors">HTTP 4xx / 5xx</option>
        <option value="403">Accès refusés</option>
        <option value="429">Limitations</option>
    </select>
</div>

<div id="vs-stream-list" class="vs-stream-list"></div>

<div class="vs-stream-footer">
    <button type="button" id="vs-clear-ip">
        Effacer le filtre IP
    </button>
    <span>Historique HTTP collecté</span>
</div>

</aside>
</div>

<section class="vs-investigation" id="vs-investigation">
    <div class="vs-investigation-header">
        <div>
            <span class="vs-eyebrow">IP INTELLIGENCE</span>
            <h2 id="vs-selected-ip">Aucune IP sélectionnée</h2>
        </div>
        <span class="vs-tag">Observation</span>
    </div>

    <div id="vs-profile">
        Sélectionner une adresse dans le flux HTTP.
    </div>

    <!-- VALMIS_DEFENSE_NAVIGATION -->
<div class="vs-policy">

    <button type="button" data-defense="allow" disabled hidden>
        Liste blanche
    </button>

    <button type="button" data-defense="temporary" disabled hidden>
        Ban temporaire
    </button>

    <button type="button" data-defense="permanent" disabled hidden>
        Bannir
    </button>

    <button type="button" data-defense="remove" disabled hidden>
        Débannir
    </button>

    <small id="vs-policy-status">
        Sélectionner une adresse IP.
    </small>

    
<!-- VALMIS_BLACKLIST_MANAGER -->


    

</div>

<!-- VALMIS_REVERSE_PROXY_MANAGER -->
<a href="/admin/reverse-proxy.php">
    Reverse Proxy Manager
</a>
<!-- VALMIS_DEFENSE_NAVIGATION_END -->
</section>

<section id="timeline" class="vi-panel">
<div class="vi-section-head">
<h2>HTTP Traffic Timeline</h2>
<span id="vi-timeline-info">Survoler un intervalle</span>
</div>
<canvas id="vi-timeline" aria-label="Chronologie HTTP"></canvas>
</section>

</section>

<div class="vi-grid">
<section class="vi-panel">
<h2>Top Countries</h2>
<div id="vi-countries"></div>
</section>

<section id="networks" class="vi-panel">
<h2>Top ASN Networks</h2>
<div id="vi-networks"></div>
</section>
</div>

<section id="clients" class="vi-panel">
<div class="vi-section-head">
<div>
<h2>IP Intelligence</h2>
<p>200 IP les plus actives. Cliquer pour investiguer.</p>
</div>
<button type="button" id="vi-export">Exporter CSV</button>
</div>
<div class="vi-scroll">
<table>
<thead><tr>
<th>Adresse IP</th>
<th>Pays / Ville</th>
<th>ASN</th>
<th>Organisation</th>
<th>HTTP</th>
<th>404</th>
<th>403</th>
<th>429</th>
<th>Login POST</th>
<th>Dernière activité</th>
</tr></thead>
<tbody id="vi-clients"></tbody>
</table>
</div>
</section>

<section id="events" class="vi-panel">
<h2>HTTP Events</h2>
<p>200 événements les plus récents.</p>
<div class="vi-scroll">
<table>
<thead><tr>
<th>Date</th><th>Adresse IP</th><th>Pays</th>
<th>ASN</th><th>Domaine</th><th>Méthode</th>
<th>Route normalisée</th><th>HTTP</th>
</tr></thead>
<tbody id="vi-events"></tbody>
</table>
</div>
</section>

<div class="vi-grid">
<section id="seo" class="vi-panel">
<h2>SEO Intelligence</h2>
<p>Domaines référents observés, robots inclus.</p>
<div id="vi-sources"></div>
</section>

<section class="vi-panel">
<h2>HTTP Status Distribution</h2>
<div id="vi-codes"></div>
</section>
</div>

<section id="health" class="vi-panel">
<h2>Infrastructure Health</h2>
<div class="vi-health">
<div>Dernier import HTTP <strong id="vi-updated">—</strong></div>
<div>Édition GeoIP <strong id="vi-edition">—</strong></div>
<div>Couverture GeoIP <strong id="vi-coverage">—</strong></div>
<div>Collecteur <strong>Instantané manuel</strong></div>
<div>Rate limiting SOC <strong>Non activé</strong></div>
<div>Politiques IP <strong>Consultation uniquement</strong></div>
<div>Equinoxe <strong>À connecter</strong></div>
</div>
</section>

</main>
</div>
</body>
</html>
