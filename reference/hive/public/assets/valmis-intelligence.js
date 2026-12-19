'use strict';

(() => {
    const $ = id => document.getElementById(id);
    const form = $('vi-filters');
    const map = $('vi-map');
    const timeline = $('vi-timeline');
    const fmt = n => Number(n || 0).toLocaleString('fr-FR');

    let data = null;
    let world = null;
    let busy = false;
    let zoom = 1;
    let panX = 0;
    let panY = 0;
    let drag = null;
    let markers = [];
    let timelineBars = [];

    // VALMIS_SOC_VISUAL_ENGINE
    let selectedIP = '';
    let selectedEvent = null;
    let activeInterval = null;
    let refreshPending = false;
    let refreshGeneration = 0;
    let flowPhase = 0;
    let lastFrame = 0;
    let pointerOrigin = null;
    let selectedMarker = null;

    const reducedMotion = window.matchMedia(
        '(prefers-reduced-motion: reduce)'
    );

    if (reducedMotion.matches) {
        $('vs-animation').checked = false;
    }

    function statusColor(status) {
        const n = Number(status);
        if (n === 403) return '#ff4964';
        if (n === 429) return '#ff9f43';
        if (n >= 500) return '#bb86fc';
        if (n >= 400) return '#e8c547';
        return '#2ce89b';
    }

    function drawFlows(ctx, project) {
        if (!data || !$('vs-flows').checked) return;

        // Destination symbolique en France.
        // Ne represente pas la position exacte du NAS.
        const destination = project(2.35, 48.86);

        const points = [...data.points]
            .sort((a,b) =>
                Number(b.requests)-Number(a.requests)
            )
            .slice(0, 60);

        ctx.save();

        for (const point of points) {
            const source = project(
                Number(point.lon),
                Number(point.lat)
            );

            const dx = destination[0] - source[0];
            const dy = destination[1] - source[1];
            const distance = Math.hypot(dx,dy);

            if (distance < 4) continue;

            const control = [
                (source[0]+destination[0])/2,
                (source[1]+destination[1])/2 -
                    Math.min(150,distance*.25)
            ];

            const color = Number(point.denied)>0
                ? '#ff4964'
                : Number(point.limited)>0
                ? '#ff9f43'
                : '#2ce89b';

            ctx.beginPath();
            ctx.moveTo(...source);
            ctx.quadraticCurveTo(
                ...control,...destination
            );

            ctx.strokeStyle = color;
            ctx.globalAlpha = .12;
            ctx.lineWidth = 3;
            ctx.setLineDash([]);
            ctx.stroke();

            ctx.globalAlpha = .65;
            ctx.lineWidth = 1.2;
            ctx.setLineDash([5,7]);
            ctx.lineDashOffset = -flowPhase;
            ctx.stroke();

            if ($('vs-animation').checked) {
                const t = (
                    flowPhase/100 +
                    Math.abs(Number(point.lon))/180
                ) % 1;

                const u = 1-t;

                const x = u*u*source[0] +
                    2*u*t*control[0] +
                    t*t*destination[0];

                const y = u*u*source[1] +
                    2*u*t*control[1] +
                    t*t*destination[1];

                ctx.beginPath();
                ctx.setLineDash([]);
                ctx.arc(x,y,2,0,Math.PI*2);
                ctx.globalAlpha = .9;
                ctx.fillStyle = color;
                ctx.fill();
            }
        }

        ctx.setLineDash([]);
        ctx.globalAlpha = 1;

        ctx.beginPath();
        ctx.arc(...destination,12,0,Math.PI*2);
        ctx.strokeStyle = '#42e8d4';
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(...destination,5,0,Math.PI*2);
        ctx.fillStyle = '#42e8d4';
        ctx.fill();

        ctx.font = 'bold 11px sans-serif';
        ctx.fillText(
            'VALMIS',
            destination[0]+15,
            destination[1]-10
        );

        ctx.restore();
    }

    function renderStream() {
        if (!data) return;

        const target = $('vs-stream-list');
        const search = $('vs-search').value
            .trim().toLowerCase();
        const filter = $('vs-stream-filter').value;


        const detail = document.getElementById(
            "vs-http-detail-content"
        );

        if (detail) {
            const activeIP =
                selectedIP || form.elements.ip.value;

            const event = selectedEvent &&
                (!activeIP || selectedEvent.ip === activeIP)
                ? selectedEvent
                : null;

            detail.replaceChildren();

            if (!event) {
                detail.textContent =
                    "Aucun evenement disponible.";
            } else {
                const labels = {
                    resource_missing: "Ressource introuvable",
                    access_denied: "Acces refuse",
                    rate_limited: "Debit limite",
                    absolute_target: "Cible HTTP absolue",
                    unusual_method: "Methode inhabituelle",
                    server_error: "Erreur serveur",
                    oversized_target: "Cible trop longue",
                    many_parameters: "Nombreux parametres",
                    long_path: "Chemin long",
                    invalid_target: "Cible invalide"
                };

                const add = (label, value) => {
                    const line = document.createElement("span");
                    line.className = "vs-detail-row";

                    const key = document.createElement("span");
                    key.textContent = label;

                    const val = document.createElement("strong");
                    val.textContent = String(value ?? "—");

                    line.append(key, val);
                    detail.appendChild(line);
                };

                add("Adresse IP", event.ip);
                add("HTTP", event.method + " " + event.status);
                add("Chemin", event.path_preview || event.path);
                // VALMIS_INSPECTION_AVAILABILITY
                const inspectionAvailable =
                    event.inspection_available == null
                        ? event.risk_score != null
                        : Number(event.inspection_available) === 1;

                const unavailable = "Non disponible";

                const inspectionFlag = value =>
                    value == null
                        ? unavailable
                        : Number(value) ? "Oui" : "Non";

                add("Inspection",
                    inspectionAvailable
                        ? "Disponible"
                        : unavailable);

                add("Parametres",
                    event.query_count ?? unavailable);

                add("Encodage",
                    inspectionFlag(event.encoded_request));

                add("Longueur",
                    event.target_length ?? unavailable);

                add("Score heuristique",
                    event.risk_score == null
                        ? unavailable
                        : event.risk_score + "/100");

                add("Masquage",
                    inspectionFlag(event.redacted));

                let indicators = [];

                try {
                    indicators = JSON.parse(
                        event.indicators || "[]"
                    );
                } catch (_) {}

                if (Array.isArray(indicators)) {
                    indicators.forEach(value => {
                        const item = document.createElement("span");
                        item.className = "vs-detail-indicator";
                        item.textContent =
                            labels[value] || String(value);
                        detail.appendChild(item);
                    });
                }
            }
        }

        const rows = data.events.filter(row => {
            const code = Number(row.status);

            if (filter === 'success' &&
                !(code >= 200 && code < 400)) return false;

            if (filter === 'errors' &&
                code < 400) return false;

            if (filter === '403' &&
                code !== 403) return false;

            if (filter === '429' &&
                code !== 429) return false;

            return !search || [
                row.ip,row.country_code,row.asn,
                row.path,row.method,row.host
            ].join(' ').toLowerCase().includes(search);
        });

        const fragment = document.createDocumentFragment();

        for (const row of rows) {
            const item = document.createElement('article');
            item.className = 'vs-event';
            item.dataset.status = String(row.status);

            const header = document.createElement('div');
            header.className = 'vs-event-header';

            const ip = node('button',row.ip,'vi-link');
            ip.type = 'button';

            ip.addEventListener('click',() => {
                selectedEvent = {...row};
                selectIP(row.ip, true);
            });

            const status = node(
                'span','HTTP '+row.status,'vs-status'
            );

            header.append(ip,status);

            const meta = node(
                'div',
                [
                    row.country_code || 'Pays inconnu',
                    row.asn ? 'AS'+row.asn : '',
                    date(row.ts)
                ].filter(Boolean).join(' · '),
                'vs-event-meta'
            );

            const path = node(
                'div',
                row.method+' '+row.path,
                'vs-event-path'
            );

            const inspect = node(
                'button', 'Inspecter la requête', 'vi-link'
            );
            inspect.type = 'button';
            inspect.addEventListener('click', () => {
                selectedEvent = {...row};
                selectIP(row.ip, true);
            });

            item.append(header,meta,path,inspect);
            fragment.append(item);
        }

        target.replaceChildren(fragment);

        $('vs-stream-count').textContent =
            fmt(rows.length)+' événements affichés';

        if (!rows.length) {
            target.append(
                node('p','Aucun événement correspondant.')
            );
        }
    }


    // VALMIS_SOC_DEFENSE_NAV
    function updateDefenseControls(ip) {
        const status = document.getElementById(
            'vs-policy-status'
        );

        const buttons = document.querySelectorAll(
            '[data-defense]'
        );

        const candidate = String(ip || '').trim();

        const available = candidate.length > 0 &&
            candidate.length <= 45 &&
            /^[0-9a-fA-F:.]+$/.test(candidate);

        buttons.forEach(button => {
            button.disabled = !available;
            button.hidden = !available;
        });

        if (status) {
            status.textContent = available
                ? 'Demande manuelle — validation locale requise.'
                : 'Sélectionner une adresse IP.';
        }
    }

    document.querySelectorAll('[data-defense]')
        .forEach(button => {

        button.addEventListener('click', () => {

            const ip = String(
                selectedIP || form.elements.ip.value || ''
            ).trim();

            if (!ip || button.disabled) return;

            const actions = {
                allow: ['allow', '15m'],
                temporary: ['ban', '1h'],
                permanent: ['ban', 'permanent'],
                remove: ['remove', '15m']
            };

            const choice = actions[button.dataset.defense];

            if (!choice) return;

            const params = new URLSearchParams({
                ip: ip,
                action: choice[0],
                duration: choice[1]
            });

            window.location.assign(
                '/admin/reverse-proxy.php?' +
                params.toString()
            );
        });
    });

    function renderProfile() {
        updateDefenseControls(
            selectedIP || form.elements.ip.value
        );

        const target = $('vs-profile');
        target.replaceChildren();

        const ip = selectedIP || form.elements.ip.value;

        if (!ip) {
            $('vs-selected-ip').textContent =
                'Aucune IP sélectionnée';
            target.textContent =
                'Sélectionner une adresse dans le flux HTTP.';
            return;
        }

        $('vs-selected-ip').textContent = ip;

        const profile = data && data.clients.find(
            row => row.ip === ip
        );

        if (!profile) {
            target.textContent =
                'Profil indisponible pour les filtres actuels.';
            return;
        }

        const fields = [
            ['Pays',profile.country_name],
            ['Ville',profile.city],
            ['ASN',profile.asn ? 'AS'+profile.asn : '—'],
            ['Organisation',profile.organization],
            ['Requêtes',fmt(profile.requests)],
            ['HTTP 404',fmt(profile.missing)],
            ['HTTP 403',fmt(profile.denied)],
            ['HTTP 429',fmt(profile.limited)],
            ['Login POST',fmt(profile.login)],
            ['Première activité',date(profile.first_seen)],
            ['Dernière activité',date(profile.last_seen)]
        ];

        for (const [label,value] of fields) {
            const field = document.createElement('div');
            field.className = 'vs-profile-field';

            field.append(
                node('small',label),
                node('strong',value || '—')
            );

            target.append(field);
        }
    }

    $('vs-search').addEventListener('input',renderStream);
    $('vs-stream-filter').addEventListener(
        'change', () => {
            selectedEvent = null;
            refresh();
        }
    );

    $('vs-clear-ip').addEventListener('click',() => {
        selectedEvent = null;
        selectedIP = '';
        form.elements.ip.value = '';
        renderProfile();
        refresh();
    });

    $('vs-flows').addEventListener('change',drawMap);
    $('vs-animation').addEventListener('change',drawMap);

    $('vs-fullscreen').addEventListener('click',async () => {
        try {
            if (document.fullscreenElement) {
                await document.exitFullscreen();
            } else {
                await $('vi-visual-console').requestFullscreen();
            }
        } catch (error) {
            $('vi-state').textContent =
                'Plein écran indisponible';
        }
    });

    document.addEventListener('fullscreenchange',() => {
        $('vs-fullscreen').textContent =
            document.fullscreenElement
            ? 'Quitter le plein écran'
            : 'Plein écran';

        requestAnimationFrame(() => {
            drawMap();
            drawTimeline();
        });
    });

    function animate(timestamp) {
        if (!document.hidden &&
            data &&
            $('vs-flows').checked &&
            $('vs-animation').checked &&
            timestamp-lastFrame >= 100) {

            flowPhase = (flowPhase+1.6)%1200;
            lastFrame = timestamp;
            drawMap();
        }

        requestAnimationFrame(animate);
    }

    requestAnimationFrame(animate);


    function node(tag, value, cls) {
        const element = document.createElement(tag);
        element.textContent = String(value ?? '—');
        if (cls) element.className = cls;
        return element;
    }

    function date(ts) {
        return new Date(Number(ts) * 1000)
            .toLocaleString('fr-FR');
    }

    function selectIP(ip, keepEvent = false) {
        if (!keepEvent) selectedEvent = null;
        selectedIP = String(ip || '');
        form.elements.ip.value = selectedIP;
        renderProfile();
        renderStream();
        refresh();
    }

    document.addEventListener('valmis:select-ip', event => {
        if (typeof event.detail === 'string') {
            selectIP(event.detail);
        }
    });

    document.addEventListener('valmis:select-period', event => {
        const start = Number(event.detail.start);
        const end = Number(event.detail.end);

        if (!Number.isInteger(start) ||
            !Number.isInteger(end) || end <= start) return;

        activeInterval = {
            start: start,
            end: Math.min(end, Math.floor(Date.now()/1000)+1)
        };

        selectedIP = '';
        selectedEvent = null;
        form.elements.ip.value = '';

        $('vs-active-period').textContent =
            date(start) + ' — ' + date(activeInterval.end);

        refresh();
    });

    $('vs-global-period').addEventListener('click', () => {
        activeInterval = null;
        selectedIP = '';
        selectedEvent = null;
        form.elements.ip.value = '';
        $('vs-active-period').textContent = '';
        refresh();
    });

    function ipButton(ip) {
        const b = node('button', ip, 'vi-link');
        b.type = 'button';
        b.addEventListener('click', () => selectIP(ip));
        return b;
    }

    function table(id, rows, columns) {
        const body = $(id);
        body.replaceChildren();

        for (const row of rows) {
            const tr = document.createElement('tr');

            for (const column of columns) {
                const td = document.createElement('td');
                const value = column(row);

                if (value instanceof Node) {
                    td.append(value);
                } else {
                    td.textContent = String(value ?? '—');
                }

                tr.append(td);
            }

            body.append(tr);
        }

        if (!rows.length) {
            const tr = document.createElement('tr');
            const td = node('td', 'Aucun résultat');
            td.colSpan = columns.length;
            tr.append(td);
            body.append(tr);
        }
    }

    function ranking(id, rows, label, action) {
        const target = $(id);
        target.replaceChildren();

        const top = rows.slice(0, 12);
        const maximum = Math.max(
            1, ...top.map(r => Number(r.requests))
        );

        for (const row of top) {
            const wrapper = document.createElement('div');
            wrapper.className = 'vi-rank';

            const line = document.createElement('div');
            line.className = 'vi-rank-line';

            const title = node(
                action ? 'button' : 'span',
                label(row),
                action ? 'vi-link' : ''
            );

            if (action) {
                title.type = 'button';
                title.addEventListener('click', () => action(row));
            }

            line.append(
                title,
                node('span', fmt(row.requests))
            );

            const progress = document.createElement('progress');
            progress.max = maximum;
            progress.value = Number(row.requests);

            wrapper.append(line, progress);

            if (row.ips !== undefined) {
                wrapper.append(
                    node('small', fmt(row.ips) + ' IP distinctes')
                );
            }

            target.append(wrapper);
        }

        if (!top.length) {
            target.append(node('p', 'Aucune donnée'));
        }
    }

    function canvasContext(canvas) {
        const rect = canvas.getBoundingClientRect();
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const w = Math.max(1, rect.width);
        const h = Math.max(1, rect.height);

        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);

        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        return {ctx, w, h};
    }

    function drawMap() {
        const {ctx, w, h} = canvasContext(map);

        ctx.fillStyle = '#080f1c';
        ctx.fillRect(0, 0, w, h);

        const scale = Math.min(w / 360, h / 180) * zoom;

        function project(lon, lat) {
            return [
                w / 2 + lon * scale + panX,
                h / 2 - lat * scale + panY
            ];
        }

        ctx.strokeStyle = '#162b3e';
        ctx.lineWidth = 0.6;

        for (let lon = -180; lon <= 180; lon += 30) {
            const a = project(lon, -90);
            const b = project(lon, 90);
            ctx.beginPath();
            ctx.moveTo(...a);
            ctx.lineTo(...b);
            ctx.stroke();
        }

        for (let lat = -90; lat <= 90; lat += 30) {
            const a = project(-180, lat);
            const b = project(180, lat);
            ctx.beginPath();
            ctx.moveTo(...a);
            ctx.lineTo(...b);
            ctx.stroke();
        }

        if (world) {
            for (const feature of world.features || []) {
                const geometry = feature.geometry;
                if (!geometry) continue;

                const polygons = geometry.type === 'Polygon'
                    ? [geometry.coordinates]
                    : geometry.type === 'MultiPolygon'
                    ? geometry.coordinates : [];

                for (const polygon of polygons) {
                    ctx.beginPath();

                    for (const ring of polygon) {
                        ring.forEach((point, index) => {
                            const p = project(point[0], point[1]);
                            if (index === 0) ctx.moveTo(...p);
                            else ctx.lineTo(...p);
                        });
                        ctx.closePath();
                    }

                    ctx.fillStyle = '#183348';
                    ctx.strokeStyle = '#31566b';
                    ctx.lineWidth = 0.65;
                    ctx.fill('evenodd');
                    ctx.stroke();
                }
            }
        }

        markers = [];

        if (!data) return;

        drawFlows(ctx,project);

        const metric = $('vi-map-mode').value;

        const points = [...data.points].sort(
            (a,b) => Number(a[metric]) - Number(b[metric])
        );

        const maximum = Math.max(
            1, ...points.map(p => Number(p[metric]))
        );

        for (const point of points) {
            const [x,y] = project(
                Number(point.lon), Number(point.lat)
            );

            if (x < -20 || x > w+20 || y < -20 || y > h+20) {
                continue;
            }

            const radius = 2.5 +
                13 * Math.sqrt(Number(point[metric]) / maximum);

            const color = Number(point.denied) > 0
                ? '#ff596b'
                : Number(point.limited) > 0
                ? '#ffad42'
                : '#2ce89b';

            ctx.beginPath();
            ctx.arc(x, y, radius + 3, 0, Math.PI*2);
            ctx.fillStyle = color + '25';
            ctx.fill();

            ctx.beginPath();
            ctx.arc(x, y, radius, 0, Math.PI*2);
            ctx.fillStyle = color + 'bb';
            ctx.fill();

            if (selectedMarker &&
                Number(selectedMarker.lat) === Number(point.lat) &&
                Number(selectedMarker.lon) === Number(point.lon)) {

                ctx.beginPath();
                ctx.arc(x,y,radius+5,0,Math.PI*2);
                ctx.strokeStyle = '#ffffff';
                ctx.lineWidth = 1.5;
                ctx.stroke();
            }

            markers.push({x,y,radius,point});
        }
    }

    function markerAt(event) {
        const rect = map.getBoundingClientRect();
        const x = event.clientX - rect.left;
        const y = event.clientY - rect.top;

        return [...markers].reverse().find(m =>
            Math.hypot(m.x-x, m.y-y) <= m.radius+5
        );
    }

    map.addEventListener('pointerdown', event => {
        pointerOrigin = {
            x:event.clientX,
            y:event.clientY
        };

        drag = {
            x:event.clientX,
            y:event.clientY,
            px:panX,
            py:panY
        };
        map.setPointerCapture(event.pointerId);
    });

    map.addEventListener('pointermove', event => {
        if (drag) {
            panX = drag.px + event.clientX - drag.x;
            panY = drag.py + event.clientY - drag.y;
            drawMap();
            return;
        }

        const hit = markerAt(event);

        $('vi-map-info').textContent = hit
            ? [
                hit.point.country || 'Zone inconnue',
                fmt(hit.point.ips) + ' IP',
                fmt(hit.point.requests) + ' requêtes',
                '403 : ' + fmt(hit.point.denied),
                '429 : ' + fmt(hit.point.limited)
            ].join(' · ')
            : 'Survoler un marqueur';
    });

    map.addEventListener('pointerup', event => {
        const origin = pointerOrigin;
        drag = null;
        pointerOrigin = null;

        if (!origin || Math.hypot(
            event.clientX-origin.x,
            event.clientY-origin.y
        ) > 5) return;

        const hit = markerAt(event);

        if (hit) {
            selectedMarker = hit.point;

            $('vi-map-info').textContent = [
                hit.point.country || 'Zone inconnue',
                fmt(hit.point.ips)+' IP',
                fmt(hit.point.requests)+' requêtes',
                '403 : '+fmt(hit.point.denied),
                '429 : '+fmt(hit.point.limited)
            ].join(' · ');

            drawMap();
        }
    });
    map.addEventListener('pointercancel', () => drag = null);

    function changeZoom(value) {
        zoom = Math.max(1, Math.min(12, value));
        if (zoom === 1) panX = panY = 0;
        drawMap();
    }

    map.addEventListener('wheel', event => {
        event.preventDefault();
        changeZoom(zoom * (event.deltaY < 0 ? 1.2 : 0.83));
    }, {passive:false});

    $('vi-zoom-in').onclick = () => changeZoom(zoom * 1.3);
    $('vi-zoom-out').onclick = () => changeZoom(zoom / 1.3);
    $('vi-map-reset').onclick = () => {
        zoom = 1;
        panX = panY = 0;
        drawMap();
    };

    $('vi-map-mode').onchange = drawMap;

    function drawTimeline() {
        const {ctx,w,h} = canvasContext(timeline);
        ctx.fillStyle = '#080f1c';
        ctx.fillRect(0,0,w,h);

        timelineBars = [];
        if (!data) return;

        const bucket = Number(data.bucket);
        const start = Math.floor(data.since / bucket) * bucket;
        const end = Math.floor(data.until / bucket) * bucket;

        const values = new Map(
            data.timeline.map(r => [Number(r.ts),r])
        );

        const count = Math.floor((end-start)/bucket)+1;
        const maximum = Math.max(
            1,...data.timeline.map(r=>Number(r.requests))
        );

        const left = 55;
        const width = Math.max(1,w-left-12);
        const height = h-40;

        ctx.font = '11px sans-serif';

        for (let i=0;i<=4;i++) {
            const y = 10 + height*i/4;
            ctx.strokeStyle = '#203447';
            ctx.beginPath();
            ctx.moveTo(left,y);
            ctx.lineTo(w-10,y);
            ctx.stroke();

            ctx.fillStyle = '#9aafc7';
            ctx.fillText(
                fmt(Math.round(maximum*(1-i/4))),
                5,y+4
            );
        }

        const bw = width / Math.max(1,count);

        for (let i=0;i<count;i++) {
            const ts = start+i*bucket;
            const row = values.get(ts) || {
                requests:0,denied:0,missing:0,limited:0
            };

            const x = left+i*bw;
            const bar = Number(row.requests)/maximum*height;

            const denied = Number(row.denied || 0);
            const limited = Number(row.limited || 0);
            const missing = Number(row.missing || 0);

            const other = Math.max(
                0,
                Number(row.requests)-denied-limited-missing
            );

            const segments = [
                [other,'#22b8cf'],
                [missing,'#e8c547'],
                [limited,'#ff9f43'],
                [denied,'#ff4964']
            ];

            let bottom = 10+height;

            for (const [value,color] of segments) {
                const segment = value/maximum*height;
                bottom -= segment;

                ctx.fillStyle = color;
                ctx.fillRect(
                    x,bottom,
                    Math.max(1,bw-1),segment
                );
            }

            timelineBars.push({x,width:bw,ts,row});
        }

        ctx.fillStyle = '#9aafc7';
        ctx.fillText(date(start),left,h-7);
        ctx.textAlign = 'right';
        ctx.fillText(date(end),w-10,h-7);
        ctx.textAlign = 'left';
    }

    timeline.addEventListener('pointermove', event => {
        const x = event.clientX -
            timeline.getBoundingClientRect().left;

        const bar = timelineBars.find(
            b => x>=b.x && x<b.x+b.width
        );

        if (bar) {
            $('vi-timeline-info').textContent =
                date(bar.ts)+' · '+fmt(bar.row.requests)+' HTTP';
        }
    });

    timeline.addEventListener('click', event => {
        if (!data) return;

        const x = event.clientX -
            timeline.getBoundingClientRect().left;

        const bar = timelineBars.find(
            b => x >= b.x && x < b.x+b.width
        );

        if (!bar) return;

        document.dispatchEvent(
            new CustomEvent('valmis:select-period', {
                detail: {
                    start: Math.max(bar.ts, Number(data.since)),
                    end: Math.min(
                        bar.ts + Number(data.bucket),
                        Number(data.until)+1
                    )
                }
            })
        );
    });

    function render() {
        for (const [key,value] of Object.entries(data.stats)) {
            const target = $('vi-kpi-'+key);
            if (target) target.textContent = fmt(value);
        }

        const select = $('vi-country');
        const selected = select.value;

        for (const country of data.countries) {
            if (![...select.options].some(o=>o.value===country.code)) {
                const option = node(
                    'option', country.name || country.code
                );
                option.value = country.code;
                select.append(option);
            }
        }

        select.value = selected;

        ranking(
            'vi-countries',data.countries,
            r => r.name || r.code,
            r => {
                form.elements.country.value = r.code;
                refresh();
            }
        );

        ranking(
            'vi-networks',data.networks,
            r => 'AS'+r.asn+' — '+(r.name || 'Inconnu'),
            r => {
                form.elements.asn.value = r.asn;
                refresh();
            }
        );

        ranking('vi-sources',data.sources,r=>r.domain);
        ranking('vi-codes',data.codes,r=>'HTTP '+r.status);

        table('vi-clients',data.clients,[
            r=>ipButton(r.ip),
            r=>[r.country_name,r.city].filter(Boolean).join(' / '),
            r=>r.asn ? 'AS'+r.asn : '—',
            r=>r.organization,
            r=>fmt(r.requests),
            r=>fmt(r.missing),
            r=>fmt(r.denied),
            r=>fmt(r.limited),
            r=>fmt(r.login),
            r=>date(r.last_seen)
        ]);

        table('vi-events',data.events,[
            r=>date(r.ts),
            r=>ipButton(r.ip),
            r=>r.country_code,
            r=>r.asn ? 'AS'+r.asn : '—',
            r=>r.host,
            r=>r.method,
            r=>r.path,
            r=>node(
                'span',r.status,
                Number(r.status)>=400 ? 'vi-orange' : 'vi-cyan'
            )
        ]);

        $('vi-updated').textContent = data.updated || 'Inconnu';
        $('vi-edition').textContent = data.edition || 'Inconnue';

        const coverage = Number(data.stats.ips)
            ? 100*Number(data.stats.resolved)/Number(data.stats.ips)
            : 0;

        $('vi-coverage').textContent = coverage.toFixed(2)+' %';

        renderStream();
        renderProfile();

        document.dispatchEvent(
            new CustomEvent("valmis:tactical-data", {
                detail: data
            })
        );

        drawMap();
        drawTimeline();
    }

    async function refresh() {
        refreshGeneration++;
        const generation = refreshGeneration;

        if (busy) {
            refreshPending = true;
            return;
        }

        busy = true;
        $('vi-state').textContent = 'Actualisation';

        try {
            const params = new URLSearchParams(new FormData(form));

            params.set('event_filter', $('vs-stream-filter').value);

            if (activeInterval) {
                params.set('start', String(activeInterval.start));
                params.set('end', String(activeInterval.end));
            }

            const response = await fetch(
                '/admin/intelligence-api.php?'+params,
                {
                    credentials:'same-origin',
                    cache:'no-store',
                    headers:{Accept:'application/json'}
                }
            );

            if (response.redirected) {
                throw new Error('Session expirée');
            }

            if (!response.ok) {
                throw new Error('HTTP '+response.status);
            }

            const incoming = await response.json();

            if (generation !== refreshGeneration) return;

            data = incoming;
            selectedIP = form.elements.ip.value.trim();

            if (data.error) throw new Error(data.error);

            render();

            $('vi-state').textContent =
                'Consultation · '+new Date().toLocaleTimeString('fr-FR');

        } catch (error) {
            $('vi-state').textContent = 'Erreur : '+error.message;
        } finally {
            busy = false;

            if (refreshPending) {
                refreshPending = false;
                refresh();
            }
        }
    }

    form.addEventListener('submit',event=>{
        event.preventDefault();
        refresh();
    });

    $('vi-reset').onclick = () => {
        form.reset();
        activeInterval = null;
        selectedEvent = null;
        $('vs-active-period').textContent = '';
        selectedIP = '';
        selectedMarker = null;
        $('vs-search').value = '';
        $('vs-stream-filter').value = 'all';
        refresh();
    };

    $('vi-export').onclick = () => {
        if (!data) return;

        function csv(value) {
            let text = String(value ?? '');

            // Neutralisation des formules de tableur.
            if (/^[\s]*[=+\-@]/.test(text)) text = "'"+text;

            return '"'+text.replace(/"/g,'""')+'"';
        }

        const columns = [
            'ip','country_name','city','asn','organization',
            'requests','missing','denied','limited','login',
            'first_seen','last_seen'
        ];

        const rows = [
            columns.map(csv).join(';'),
            ...data.clients.map(row =>
                columns.map(key=>csv(row[key])).join(';')
            )
        ];

        const url = URL.createObjectURL(
            new Blob(
                ['\ufeff'+rows.join('\r\n')],
                {type:'text/csv;charset=utf-8'}
            )
        );

        const a = document.createElement('a');
        a.href = url;
        a.download = 'valmis-ip-intelligence.csv';
        a.click();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
    };

    window.addEventListener('resize',()=>{
        drawMap();
        drawTimeline();
    });

    fetch('/assets/valmis-world.geojson',{
        credentials:'same-origin'
    })
    .then(r=>{
        if (!r.ok) throw new Error('GeoJSON indisponible');
        return r.json();
    })
    .then(json=>{
        world = json;
        drawMap();
    })
    .catch(()=>{
        $('vi-map-info').textContent = 'Fond cartographique indisponible';
    });

    setInterval(()=>{
        if ($('vi-auto').checked && !document.hidden) refresh();
    },30000);

    refresh();
})();


/* VALMIS_SOC_INVESTIGATION_PANEL */
(function () {
    "use strict";

    function initialize() {
        const dock = document.getElementById(
            "vs-investigation-dock"
        );
        const investigation = document.getElementById(
            "vs-investigation"
        );

        if (dock && investigation) {
            dock.appendChild(investigation);
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded", initialize
        );
    } else {
        initialize();
    }
})();


/* VALMIS_SOC_THREE_COLUMNS */
(function () {
    "use strict";

    function arrangeWorkspace() {
        const workspace =
            document.querySelector(".vs-workspace");

        const stream =
            document.querySelector(".vs-stream");

        const map =
            document.getElementById("map");

        const investigation =
            document.getElementById("vs-investigation");

        const inspection =
            document.querySelector(".vs-http-detail");

        const dock =
            document.getElementById("vs-investigation-dock");

        if (!workspace || !stream || !map ||
            !investigation || !inspection) {
            console.warn("SOC workspace: elements missing");
            return;
        }

        if (document.getElementById("vs-right-column")) {
            return;
        }

        const right = document.createElement("aside");

        right.id = "vs-right-column";
        right.className = "vs-right-column";

        right.appendChild(investigation);
        right.appendChild(inspection);

        workspace.insertBefore(stream, map);
        workspace.appendChild(right);

        if (dock) {
            dock.remove();
        }

        workspace.classList.add("vs-three-columns");

        window.dispatchEvent(new Event("resize"));
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            arrangeWorkspace
        );
    } else {
        arrangeWorkspace();
    }
})();


/* VALMIS_SOC_TACTICAL_CENTER */
(function () {
    "use strict";

    let current = null;
    let radar = null;
    let radarPoints = [];
    let selectedIP = null;
    let mode = "volume";
    let animationFrame = null;
    let lastFrame = 0;
    let phase = 0;

    const reducedMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
    );

    const byId = id => document.getElementById(id);

    function element(tag, text, cls) {
        const node = document.createElement(tag);

        if (text !== undefined) {
            node.textContent = String(text);
        }

        if (cls) node.className = cls;

        return node;
    }

    function number(value) {
        const n = Number(value);
        return Number.isFinite(n) ? Math.max(0, n) : 0;
    }

    function fmt(value) {
        return number(value).toLocaleString("fr-FR");
    }

    function clients() {
        if (!current || !Array.isArray(current.clients)) {
            return [];
        }

        return current.clients.slice().sort((a,b) =>
            number(b.requests) - number(a.requests)
        ).slice(0,20);
    }

    function errorRatio(row) {
        return Math.min(1, (
            number(row.missing) +
            number(row.denied) +
            number(row.limited)
        ) / Math.max(1,number(row.requests)));
    }

    function color(row) {
        const ratio = errorRatio(row);

        if (ratio >= 0.75) return "#fb923c";
        if (ratio >= 0.25) return "#facc15";
        if (number(row.requests) >= 100) return "#22d3ee";

        return "#34d399";
    }

    /* VALMIS_SOC_UNIFIED_WORKSPACE */
    function select(row, notify = true) {
        selectedIP = row.ip;

        const profile = byId("vt-selected");

        if (profile) {
            profile.replaceChildren();

            profile.append(
                element("strong",row.ip),
                element("span",
                    (row.country_name || "Pays inconnu") +
                    " · " +
                    (row.organization || "ASN inconnu")
                ),
                element("span",
                    fmt(row.requests) + " requêtes HTTP"
                ),
                element("span",
                    "404 : " + fmt(row.missing) +
                    " | 403 : " + fmt(row.denied) +
                    " | 429 : " + fmt(row.limited)
                )
            );
        }

        renderRanking();
        drawRadar();

        if (notify) {
            document.dispatchEvent(
                new CustomEvent("valmis:select-ip", {
                    detail: String(row.ip)
                })
            );
        }
    }

    function drawRadar() {
        if (!radar || !radar.isConnected) return;

        const rect = radar.getBoundingClientRect();

        if (rect.width < 10 || rect.height < 10) return;

        const dpr = Math.min(window.devicePixelRatio || 1,2);
        const width = Math.round(rect.width);
        const height = Math.round(rect.height);

        if (radar.width !== Math.round(width*dpr) ||
            radar.height !== Math.round(height*dpr)) {

            radar.width = Math.round(width*dpr);
            radar.height = Math.round(height*dpr);
        }

        const ctx = radar.getContext("2d");

        ctx.setTransform(dpr,0,0,dpr,0,0);
        ctx.clearRect(0,0,width,height);

        const cx = width/2;
        const cy = height/2;
        const radius = Math.max(5,Math.min(cx,cy)-12);

        ctx.fillStyle = "#07131c";
        ctx.fillRect(0,0,width,height);

        ctx.strokeStyle = "#214b49";
        ctx.lineWidth = 1;

        for (let i=1;i<=4;i++) {
            ctx.beginPath();
            ctx.arc(cx,cy,radius*i/4,0,Math.PI*2);
            ctx.stroke();
        }

        for (let i=0;i<8;i++) {
            const angle = i*Math.PI/4;

            ctx.beginPath();
            ctx.moveTo(cx,cy);
            ctx.lineTo(
                cx+Math.cos(angle)*radius,
                cy+Math.sin(angle)*radius
            );
            ctx.stroke();
        }

        if (!reducedMotion.matches) {
            ctx.beginPath();
            ctx.moveTo(cx,cy);
            ctx.arc(cx,cy,radius,phase-0.65,phase);
            ctx.closePath();
            ctx.fillStyle = "rgba(34,197,94,.10)";
            ctx.fill();

            ctx.beginPath();
            ctx.moveTo(cx,cy);
            ctx.lineTo(
                cx+Math.cos(phase)*radius,
                cy+Math.sin(phase)*radius
            );
            ctx.strokeStyle = "#34d399";
            ctx.stroke();
        }

        const rows = clients();

        const max = Math.max(
            1,...rows.map(row=>number(row.requests))
        );

        radarPoints = [];

        rows.forEach((row,index) => {
            const volume = number(row.requests)/max;
            const ratio = errorRatio(row);

            const metric = mode === "volume"
                ? volume : ratio;

            const distance =
                radius*(0.16+0.74*(1-Math.sqrt(metric)));

            const angle = index*2.39996323;

            const x = cx+Math.cos(angle)*distance;
            const y = cy+Math.sin(angle)*distance;

            const size = 3+Math.sqrt(volume)*8;
            const c = color(row);

            ctx.beginPath();
            ctx.arc(x,y,size+4,0,Math.PI*2);
            ctx.fillStyle = c+"22";
            ctx.fill();

            ctx.beginPath();
            ctx.arc(x,y,size,0,Math.PI*2);
            ctx.fillStyle = c;
            ctx.fill();

            if (selectedIP === row.ip) {
                ctx.strokeStyle = "#ffffff";
                ctx.lineWidth = 2;
                ctx.stroke();
            }

            radarPoints.push({x,y,size,row});
        });
    }

    function animate(time) {
        if (!radar || !radar.isConnected) {
            animationFrame = null;
            return;
        }

        if (time-lastFrame >= 100) {
            const elapsed = lastFrame
                ? Math.min(time-lastFrame,250) : 100;

            phase += elapsed*0.0007;
            lastFrame = time;

            if (!document.hidden &&
                !reducedMotion.matches &&
                !radar.closest("[hidden]")) {
                drawRadar();
            }
        }

        animationFrame = requestAnimationFrame(animate);
    }

    function renderRanking() {
        const target = byId("vt-ranking");

        if (!target) return;

        target.replaceChildren();

        const rows = clients();
        const max = Math.max(
            1,...rows.map(row=>number(row.requests))
        );

        rows.forEach(row => {
            const button = element("button",undefined,
                "vt-rank-row");

            button.type = "button";

            if (selectedIP === row.ip) {
                button.classList.add("vt-selected");
            }

            const ip = element("span",row.ip,"vt-rank-ip");
            const track = element("span",undefined,"vt-track");
            const bar = element("span",undefined,"vt-bar");

            bar.style.width =
                (number(row.requests)/max*100)+"%";

            bar.style.backgroundColor = color(row);

            track.appendChild(bar);

            button.append(
                ip,
                track,
                element("strong",fmt(row.requests))
            );

            button.addEventListener("click",()=>select(row));

            target.appendChild(button);
        });
    }

    function renderTimeline() {
        const target = byId("vt-timeline");

        if (!target || !current) return;

        target.replaceChildren();

        const rows = Array.isArray(current.timeline)
            ? current.timeline.slice() : [];

        if (!rows.length) {
            target.textContent = "Aucun intervalle disponible.";
            return;
        }

        // Les champs temporels sont contrôlés avant affichage.
        const normalized = rows.map(row => {
            const ts = Number(
                row.ts ?? row.bucket ?? row.time
            );

            const missing = number(row.missing);
            const denied = number(row.denied);
            const limited = number(row.limited);

            const total = Math.max(
                number(row.total ?? row.requests ?? row.count),
                number(row.other)+missing+denied+limited
            );

            return {
                ts,
                total,
                missing,
                denied,
                limited,
                other: Math.max(
                    0,total-missing-denied-limited
                )
            };
        }).filter(row =>
            Number.isFinite(row.ts) && row.ts > 0
        ).sort((a,b)=>a.ts-b.ts);

        if (!normalized.length) {
            target.textContent =
                "Format temporel à vérifier.";
            return;
        }

        const max = Math.max(
            1,...normalized.map(row=>row.total)
        );

        normalized.forEach(row => {
            const date = new Date(
                row.ts > 1e12 ? row.ts : row.ts*1000
            );

            const label = date.toLocaleString("fr-FR",{
                day:"2-digit",
                month:"2-digit",
                hour:"2-digit",
                minute:"2-digit"
            });

            const line = element(
                "button",undefined,"vt-time-row"
            );

            line.type = "button";

            const track = element(
                "span",undefined,"vt-time-track"
            );

            [
                [row.other,"#0891b2"],
                [row.missing,"#d97706"],
                [row.denied,"#ef4444"],
                [row.limited,"#a78bfa"]
            ].forEach(([value,c]) => {
                const bar = element("span");
                bar.style.height = (value/max*100)+"%";
                bar.style.width = "100%";
                bar.style.backgroundColor = c;
                track.appendChild(bar);
            });

            line.title = label +
                " | HTTP : " + fmt(row.total) +
                " | 404 : " + fmt(row.missing) +
                " | 403 : " + fmt(row.denied) +
                " | 429 : " + fmt(row.limited);

            line.append(
                element("strong",fmt(row.total)),
                track,
                element("span",label,"vt-time-label")
            );

            line.addEventListener("click",()=>{
                const info = byId("vt-time-detail");

                info.textContent =
                    label+" — "+fmt(row.total)+" HTTP" +
                    " | 404 : "+fmt(row.missing) +
                    " | 403 : "+fmt(row.denied) +
                    " | 429 : "+fmt(row.limited);

                const start = Math.max(
                    row.ts,
                    Number(current.since)
                );

                const end = Math.min(
                    row.ts + Number(current.bucket),
                    Number(current.until) + 1
                );

                if (Number.isInteger(start) &&
                    Number.isInteger(end) &&
                    end > start) {

                    document.dispatchEvent(
                        new CustomEvent(
                            "valmis:select-period", {
                                detail: {start, end}
                            }
                        )
                    );
                }
            });

            target.appendChild(line);
        });
    }

    function togglePanel(button,panel) {
        panel.hidden = !panel.hidden;

        panel.style.display =
            panel.hidden ? "none" : "";

        button.setAttribute(
            "aria-expanded",String(!panel.hidden)
        );

        const layout = byId("vt-map-layout");

        layout.classList.toggle(
            "vt-no-radar",byId("vt-radar-panel").hidden
        );

        layout.classList.toggle(
            "vt-no-timeline",byId("vt-time-panel").hidden
        );

        requestAnimationFrame(()=>{
            window.dispatchEvent(new Event("resize"));
            drawRadar();
        });
    }

    function initialize() {
        if (byId("vt-map-layout")) return;

        const map = byId("map");
        if (!map) return;

        const wrap = map.querySelector(".vi-map-wrap");

        if (!wrap) {
            console.warn("VALMIS Tactical: map wrap missing");
            return;
        }

        const layout = element("div",undefined,"vt-map-layout");
        layout.id = "vt-map-layout";

        const radarPanel = element(
            "section",undefined,"vt-panel"
        );
        radarPanel.id = "vt-radar-panel";

        const timePanel = element(
            "section",undefined,"vt-panel"
        );
        timePanel.id = "vt-time-panel";

        const controls = element(
            "div",undefined,"vt-controls"
        );

        const radarToggle = element("button","Radar IP");
        const timeToggle = element("button","Timeline");

        [radarToggle,timeToggle].forEach(button=>{
            button.type = "button";
            button.setAttribute("aria-expanded","true");
            controls.appendChild(button);
        });

        radarToggle.addEventListener("click",()=>
            togglePanel(radarToggle,radarPanel)
        );

        timeToggle.addEventListener("click",()=>
            togglePanel(timeToggle,timePanel)
        );

        radar = element("canvas");
        radar.id = "vt-radar";
        radar.setAttribute(
            "aria-label","Radar des adresses IP actives"
        );

        const selector = element("select");

        [
            ["volume","Volume HTTP"],
            ["errors","Ratio 403/404/429"]
        ].forEach(([value,label])=>{
            const option = element("option",label);
            option.value = value;
            selector.appendChild(option);
        });

        selector.addEventListener("change",()=>{
            mode = selector.value;
            drawRadar();
        });

        const selected = element(
            "div","Sélectionner une IP","vt-ip-detail"
        );
        selected.id = "vt-selected";

        radarPanel.append(
            element("h3","IP ACTIVITY RADAR"),
            selector,
            radar,
            element("small",
                "Taille : volume · Centre : activité"),
            selected
        );

        const timeline = element(
            "div",undefined,"vt-timeline"
        );
        timeline.id = "vt-timeline";

        const timeDetail = element(
            "small","Sélectionner un intervalle"
        );
        timeDetail.id = "vt-time-detail";

        const legend = element(
            "div",undefined,"vt-timeline-legend"
        );

        [
            ["Autres HTTP","#0891b2"],
            ["HTTP 404","#d97706"],
            ["HTTP 403","#ef4444"],
            ["HTTP 429","#a78bfa"]
        ].forEach(([label,color]) => {
            const item = element("span");
            const dot = element("i");

            dot.style.backgroundColor = color;

            item.append(dot,element("span",label));
            legend.appendChild(item);
        });

        timePanel.append(
            element("h3","HTTP TIMELINE — INVESTIGATION"),
            legend,
            timeline,
            timeDetail
        );

        wrap.before(controls,layout);
        layout.append(radarPanel,wrap);
        layout.after(timePanel);

        timePanel.classList.add("vt-horizontal-timeline");

        const rankingPanel = element(
            "section",undefined,"vt-ranking-panel"
        );

        const ranking = element("div");
        ranking.id = "vt-ranking";

        rankingPanel.append(
            element("h3","TOP 20 IP — VOLUME HTTP"),
            ranking
        );

        map.appendChild(rankingPanel);

        radar.addEventListener("click",event=>{
            const rect = radar.getBoundingClientRect();
            const x = event.clientX-rect.left;
            const y = event.clientY-rect.top;

            const point = radarPoints.slice().sort((a,b)=>
                Math.hypot(a.x-x,a.y-y)-
                Math.hypot(b.x-x,b.y-y)
            )[0];

            if (point &&
                Math.hypot(point.x-x,point.y-y)
                <= point.size+6) {
                select(point.row);
            }
        });

        if (current) {
            renderRanking();
            renderTimeline();
        }

        if (typeof ResizeObserver !== "undefined") {
            new ResizeObserver(()=>{
                drawRadar();
            }).observe(radar);
        }

        if (!animationFrame) {
            animationFrame = requestAnimationFrame(animate);
        }

        window.dispatchEvent(new Event("resize"));
    }

    document.addEventListener("valmis:tactical-data",event=>{
        current = event.detail;

        initialize();
        renderRanking();
        renderTimeline();

        const input = document.querySelector(
            'input[name="ip"]'
        );

        const activeIP = input
            ? input.value.trim() : "";

        selectedIP = activeIP || null;

        const row = clients().find(
            item => item.ip === selectedIP
        );

        if (row) {
            select(row, false);
        } else {
            const profile = byId("vt-selected");

            if (profile) {
                profile.textContent =
                    "Sélectionner une IP";
            }

            renderRanking();
        }

        drawRadar();
    });

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",initialize
        );
    } else {
        initialize();
    }

})();


// VALMIS_ADAPTIVE_WORKSPACE
(() => {
    function initAdaptiveWorkspace() {
        const panel = document.getElementById(
            "vs-right-column"
        );

        const workspace = document.querySelector(
            ".vs-workspace"
        );

        const ipInput = document.querySelector(
            'input[name="ip"]'
        );

        const clearButton = document.getElementById(
            "vs-clear-ip"
        );

        if (!panel || !workspace || !ipInput) {
            return;
        }

        const close = document.createElement("button");

        close.type = "button";
        close.className = "va-close-investigation";
        close.textContent = document.documentElement.lang
            .startsWith("en")
            ? "Close investigation"
            : "Fermer l'investigation";

        close.addEventListener("click", () => {
            if (clearButton) {
                clearButton.click();
            }
            synchronize();
        });

        panel.prepend(close);

        let previous = null;

        function synchronize() {
            const heading = document.getElementById(
                "vs-selected-ip"
            );

            const value = ipInput.value.trim();
            const displayed = heading
                ? heading.textContent.trim()
                : "";

            const selected = Boolean(
                value && displayed.includes(value)
            );

            if (selected === previous) {
                return;
            }

            previous = selected;

            panel.hidden = !selected;

            workspace.classList.toggle(
                "va-no-selection",
                !selected
            );

            requestAnimationFrame(() => {
                window.dispatchEvent(
                    new Event("resize")
                );
            });
        }

        const observer = new MutationObserver(
            synchronize
        );

        const heading = document.getElementById(
            "vs-selected-ip"
        );

        if (heading) {
            observer.observe(heading, {
                childList: true,
                subtree: true,
                characterData: true
            });
        }

        document.addEventListener(
            "valmis:tactical-data",
            synchronize
        );

        document.addEventListener(
            "click",
            () => requestAnimationFrame(synchronize)
        );

        ipInput.addEventListener(
            "change", synchronize
        );

        synchronize();
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            initAdaptiveWorkspace
        );
    } else {
        initAdaptiveWorkspace();
    }
})();

