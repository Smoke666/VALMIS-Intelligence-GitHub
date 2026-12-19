'use strict';
const $ = id => document.getElementById(id);
const fmt = n => Number(n || 0).toLocaleString('fr-FR');
const map = L.map('map').setView([25,10],2);
L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',{attribution:'© OpenStreetMap contributors',maxZoom:18}).addTo(map);
const markers = L.layerGroup().addTo(map);
async function get(route,params) {
 const url = '/admin/threatmap-api.php?' + new URLSearchParams({route,...params});
 const r = await fetch(url,{credentials:'same-origin',cache:'no-store'});
 if (!r.ok) throw new Error('API HTTP ' + r.status);
 return r.json();
}
function cell(row,value) { const td=document.createElement('td');td.textContent=String(value??'—');row.append(td); }
async function load() {
 try {
  const q={period:$('period').value,action:$('action').value};
  const [summary,sources,ports]=await Promise.all([get('summary',q),get('sources',{...q,limit:1000}),get('ports',q)]);
  $('error').textContent=''; $('accept').textContent=fmt(summary.actions?.ACCEPT); $('drop').textContent=fmt(summary.actions?.DROP); $('ips').textContent=fmt(summary.unique_ips);
  markers.clearLayers(); $('sources').replaceChildren(); $('ports').replaceChildren();
  for (const s of sources) {
   if (s.lat != null && s.lon != null) L.circleMarker([s.lat,s.lon],{radius:Math.max(4,Math.min(18,4+Math.log2(Number(s.total)+1))),color:Number(s.drop)>Number(s.accept)?'#ff7085':'#43d7a0',fillOpacity:.55}).addTo(markers).bindPopup(`${String(s.country??'—')} · ASN ${String(s.asn??'—')}`);
  }
  for (const s of sources.slice(0,250)) {const tr=document.createElement('tr');[s.ip,s.country,s.asn,fmt(s.accept),fmt(s.drop)].forEach(v=>cell(tr,v));$('sources').append(tr);}
  for (const p of ports) {const tr=document.createElement('tr');[p.port,fmt(p.accept),fmt(p.drop)].forEach(v=>cell(tr,v));$('ports').append(tr);}
 } catch(e) { $('error').textContent='Erreur : '+e.message; }
}
$('reload').addEventListener('click',load);
$('period').addEventListener('change',load);
$('action').addEventListener('change',load);
load();setInterval(load,30000);
