
(function(){const matrix=document.getElementById('tab-matrix');if(!matrix)return;
const panel=document.createElement('section');panel.className='premium-card';panel.id='itcl-matrix-group-summary';
panel.innerHTML='<h3>Workpaper control groups</h3><p>Findings are consolidated by control area. Individual technical checks remain accessible when expanded; manual testing is requested separately in Requirements Assistant.</p><p class="itcl-disclaimer">Optional security checks are disabled by default. Other system matrices remain unchanged.</p>';
matrix.insertBefore(panel,matrix.firstChild);
})();
