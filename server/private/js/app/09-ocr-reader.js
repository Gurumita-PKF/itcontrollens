
/* IT ControlLens - reads text from evidence screenshots (offline OCR).
   Tesseract 5 (LSTM, English) runs entirely in the browser from data embedded in this file.
   Nothing is uploaded. The engine is loaded only the first time a screenshot is read. */
(function(){
  'use strict';
  var IMG_RE=/\.(png|jpe?g|bmp|gif|webp)$/i;
  var enginePromise=null, CORE_TXT=null;
  async function fetchTxt(u){var r=await fetch(u,{credentials:'same-origin'});if(!r.ok)throw new Error('OCR engine could not be downloaded.');return r.text();}

  function b64ToBytes(b64){
    var bin=atob(b64.replace(/\s+/g,'')),n=bin.length,out=new Uint8Array(n);
    for(var i=0;i<n;i++)out[i]=bin.charCodeAt(i);
    return out;
  }
  async function gunzip(bytes){
    if(typeof DecompressionStream==='undefined')throw new Error('This browser cannot decompress the OCR language data. Use a current Edge, Chrome or Firefox.');
    var ds=new DecompressionStream('gzip');
    var buf=await new Response(new Blob([bytes]).stream().pipeThrough(ds)).arrayBuffer();
    return new Uint8Array(buf);
  }
  function src0(){return CORE_TXT||'';}
  function loadEngine(onStatus){
    if(enginePromise)return enginePromise;
    enginePromise=(async function(){
      onStatus&&onStatus('Loading OCR engine…');
      await new Promise(function(r){setTimeout(r,30);});
      if(CORE_TXT==null)CORE_TXT=await fetchTxt('/js/app/ocr/tesseract-core.txt');
      if(typeof window.TesseractCore!=='function'){
        var src={textContent:CORE_TXT};
        var s=document.createElement('script');
        s.textContent=src.textContent;
        document.head.appendChild(s);
        if(typeof window.TesseractCore!=='function')throw new Error('OCR engine could not start in this browser.');
      }
      /* Hand the embedded WebAssembly bytes over directly so no fetch() of a data: URL is attempted. */
      var opts={print:function(){},printErr:function(){}};
      var txt=src0(),key='data:application/octet-stream;base64,',i0=txt.indexOf(key+'AGFzbQ');
      if(i0>0){var i1=txt.indexOf(txt.charAt(i0-1),i0);opts.wasmBinary=b64ToBytes(txt.slice(i0+key.length,i1));}
      var M=await window.TesseractCore(opts);
      onStatus&&onStatus('Loading English language model…');
      var gz=b64ToBytes(await fetchTxt('/js/app/ocr/eng.b64.txt'));
      var data=await gunzip(gz);
      try{M.FS.mkdir('/tessdata');}catch(e){}
      M.FS.writeFile('/tessdata/eng.traineddata',data);
      var api=new M.TessBaseAPI();
      if(api.Init('/tessdata','eng',1)!==0)throw new Error('OCR language model failed to initialise.');
      api.SetVariable('preserve_interword_spaces','1');
      api.SetVariable('user_defined_dpi','300');
      return {M:M,api:api};
    })();
    enginePromise.catch(function(){enginePromise=null;});
    return enginePromise;
  }

  function decodeImage(file){
    return new Promise(function(resolve,reject){
      var url=URL.createObjectURL(file),img=new Image();
      img.onload=function(){URL.revokeObjectURL(url);resolve(img);};
      img.onerror=function(){URL.revokeObjectURL(url);reject(new Error(file.name+': image could not be decoded.'));};
      img.src=url;
    });
  }
  /* Grayscale; small screenshots are upscaled and dark-theme captures are inverted,
     both of which materially improve LSTM accuracy on UI text. */
  function toGray(img){
    var w=img.naturalWidth,h=img.naturalHeight;
    var scale=Math.max(w,h)<1800?2:1;
    var maxSide=6000;
    if(Math.max(w,h)*scale>maxSide)scale=maxSide/Math.max(w,h);
    var W=Math.max(1,Math.round(w*scale)),H=Math.max(1,Math.round(h*scale));
    var c=document.createElement('canvas');c.width=W;c.height=H;
    var x=c.getContext('2d',{willReadFrequently:true});
    x.fillStyle='#fff';x.fillRect(0,0,W,H);
    x.imageSmoothingQuality='high';x.drawImage(img,0,0,W,H);
    var d=x.getImageData(0,0,W,H).data,g=new Uint8Array(W*H),sum=0;
    for(var i=0,j=0;j<g.length;i+=4,j++){var v=(d[i]*299+d[i+1]*587+d[i+2]*114)/1000|0;g[j]=v;sum+=v;}
    if(sum/g.length<110){for(var k=0;k<g.length;k++)g[k]=255-g[k];}
    /* Contrast-normalise: background (most common tone) to white, ink (darkest 1%) to black, with a
       gamma that darkens faint anti-aliased strokes such as thin underscores and dots. */
    var hist=new Uint32Array(256);for(var a=0;a<g.length;a++)hist[g[a]]++;
    var bg=0;for(var b=1;b<256;b++)if(hist[b]>hist[bg])bg=b;
    var acc=0,fg=0,lim=g.length*0.01;for(var c2=0;c2<256;c2++){acc+=hist[c2];if(acc>=lim){fg=c2;break;}}
    if(bg-fg>40){
      var lut=new Uint8Array(256);
      for(var v2=0;v2<256;v2++){var r=(v2-fg)/(bg-fg);r=r<0?0:r>1?1:r;lut[v2]=Math.round(255*Math.pow(r,2.2));}
      for(var e2=0;e2<g.length;e2++)g[e2]=lut[g[e2]];
    }
    return {g:g,W:W,H:H};
  }


  /* Rebuild the text from word boxes so that column spacing survives and underscores, which the
     LSTM model tends to drop in console fonts (PASS_MAX_DAYS -> "PASS MAX DAYS"), are restored by
     checking the pixels between two words for a continuous baseline stroke. */
  function layoutFromTSV(tsv,p){
    var rows=tsv.split('\n'),words=[];
    for(var i=0;i<rows.length;i++){
      var c=rows[i].split('\t');
      if(c.length<12||c[0]!=='5')continue;
      var txt=c.slice(11).join('\t');if(!txt.trim())continue;
      words.push({k:c[2]+'.'+c[3]+'.'+c[4],b:c[2]+'.'+c[3],l:+c[6],t:+c[7],w:+c[8],h:+c[9],s:txt});
    }
    if(!words.length)return '';
    var lines=[],cur=null;
    words.forEach(function(wd){if(!cur||cur.k!==wd.k){cur={k:wd.k,b:wd.b,w:[]};lines.push(cur);}cur.w.push(wd);});
    var g=p.g,W=p.W,H=p.H,sum=0,n=0;
    for(var q=0;q<g.length;q+=7){sum+=g[q];n++;}
    var thr=170;
    var chars=0,px=0,minL=Infinity;
    words.forEach(function(wd){chars+=wd.s.length;px+=wd.w;if(wd.l<minL)minL=wd.l;});
    var cwAll=px/Math.max(1,chars);
    var per=words.map(function(wd){return wd.w/Math.max(1,wd.s.length);}).sort(function(a,b){return a-b;});
    var cwMed=per[per.length>>1]||cwAll;
    function darkCount(o,x0,x1){var c=0;for(var x=x0;x<=x1;x++)if(g[o+x]<thr)c++;return c;}
    /* A real underscore is a thin horizontal stroke spanning [x0,x1] with clear background above it.
       Coloured buttons, highlights and table borders fail the "clear above" or thickness tests. */
    function strokeIn(x0,x1,y0,y1,top,lh,nb){
      x0=Math.max(0,x0|0);x1=Math.min(W-1,x1|0);y0=Math.max(0,y0|0);y1=Math.min(H-1,y1|0);
      var span=x1-x0+1;if(span<3||y1<y0)return false;
      for(var y=y0;y<=y1;y++){
        if(darkCount(y*W,x0,x1)<span*0.85)continue;
        var th=1;while(y+th<=y1&&darkCount((y+th)*W,x0,x1)>=span*0.85)th++;
        if(th>Math.max(3,lh*0.18))return false;
        /* Underlines and pill/button borders continue beneath the next word; an underscore does not. */
        if(nb){var u0=(nb.l+nb.w*0.2)|0,u1=(nb.l+nb.w*0.8)|0,under=0;for(var t2=0;t2<th;t2++)under=Math.max(under,darkCount((y+t2)*W,u0,u1));if(under>=(u1-u0+1)*0.5)return false;}
        var clear=0,tot=0;
        for(var yy=Math.max(0,(top+lh*0.15)|0);yy<y-1;yy++){tot+=span;clear+=span-darkCount(yy*W,x0,x1);}
        return tot>0&&clear/tot>=0.94;
      }
      return false;
    }
    function runStart(xEnd,y0,y1){
      y0=Math.max(0,y0|0);y1=Math.min(H-1,y1|0);xEnd=Math.min(W-1,xEnd|0);var best=null;
      for(var y=y0;y<=y1;y++){var o=y*W,x=xEnd,skip=0;while(x>0&&g[o+x]>=thr&&skip<5){x--;skip++;}var e=x,r=0;while(x>0&&g[o+x]<thr){r++;x--;}if(!best||r>best.r)best={r:r,x0:x+1,x1:e};}
      return best;
    }
    var out=[],prevB=null;
    lines.forEach(function(ln){ln.top=Infinity;ln.bot=0;ln.w.forEach(function(wd){ln.top=Math.min(ln.top,wd.t);ln.bot=Math.max(ln.bot,wd.t+wd.h);});});
    lines.forEach(function(ln,li){
      var ws=ln.w,top=ln.top,bot=ln.bot,ch=0,pw=0;
      ws.forEach(function(wd){ch+=wd.s.length;pw+=wd.w;});
      var nx=lines[li+1],limit=(nx&&nx.top>bot)?nx.top-1:H-1;
      var lh=bot-top,cw=Math.max(cwAll*0.6,Math.min(cwAll*1.6,pw/Math.max(1,ch)));
      var s=new Array(Math.min(40,Math.max(0,Math.round((ws[0].l-minL)/cwAll)))+1).join(' ')+ws[0].s;
      for(var j=1;j<ws.length;j++){
        var a=ws[j-1],b=ws[j],aR=a.l+a.w,gap=b.l-aR,nested=gap<=0;
        /* A word box that overlaps the previous one means Tesseract split a single connected blob,
           typically KEY_NAME; inspect the strip just left of the second word in that case. */
        var yb0=top+lh*0.55,yb1=Math.min(limit,bot+lh*0.8);
        var hit=false;
        if(nested){var rs=runStart(b.l-1,yb0,yb1);hit=!!rs&&rs.r>=cwMed*0.6&&strokeIn(rs.x0+1,rs.x1-1,yb0,yb1,top,lh,b);}
        else if(gap<cw*3.2)hit=strokeIn(aR+1,b.l-2,yb0,yb1,top,lh,b);
        if(hit){s+=nested?'_':new Array(Math.max(1,Math.round(gap/cw))+1).join('_');}
        else s+=gap<cw*1.8?' ':new Array(Math.min(40,Math.round(gap/cw))+1).join(' ');
        s+=b.s;
      }
      if(prevB!==null&&prevB!==ln.b)out.push('');
      out.push(s);prevB=ln.b;
    });
    return out.join('\n');
  }

  async function recognize(file,onStatus){
    var eng=await loadEngine(onStatus);
    onStatus&&onStatus('Reading '+file.name+'…');
    var img=await decodeImage(file);
    var p=toGray(img);
    await new Promise(function(r){setTimeout(r,20);});
    var M=eng.M,api=eng.api,ptr=M._malloc(p.g.length);
    try{
      M.HEAPU8.set(p.g,ptr);
      api.SetPageSegMode(6);
      api.SetImage(ptr,p.W,p.H,1,p.W);
      var text='';
      try{text=layoutFromTSV(api.GetTSVText(0)||'',p);}catch(e){text='';}
      if(!text)text=api.GetUTF8Text()||'';
      var conf=api.MeanTextConf();
      api.Clear();
      text=text.replace(/\r/g,'').replace(/[ \t]+$/gm,'').replace(/\n{3,}/g,'\n\n').trim();
      return {text:text,confidence:conf,width:img.naturalWidth,height:img.naturalHeight};
    }finally{M._free(ptr);}
  }

  function isImage(f){return f&&((f.type&&/^image\//.test(f.type))||IMG_RE.test(f.name||''));}

  /* Turn screenshots into plain-text evidence files so every existing parser receives TXT as before. */
  async function convertFiles(files,onStatus){
    var out=[],notes=[];
    for(var i=0;i<files.length;i++){
      var f=files[i];
      if(!isImage(f)){out.push(f);continue;}
      try{
        var r=await recognize(f,onStatus);
        if(!r.text){notes.push(f.name+': no readable text found');continue;}
        out.push(new File([r.text+'\n'],f.name.replace(/\.[^.]+$/,'')+'.ocr.txt',{type:'text/plain',lastModified:f.lastModified||Date.now()}));
        notes.push(f.name+': text read by OCR ('+Math.round(r.confidence)+'% confidence)');
      }catch(e){notes.push(f.name+': '+e.message);}
    }
    return {files:out,notes:notes};
  }

  /* ---------- Evidence upload integration (non-invasive) ---------- */
  function overlay(msg){
    var el=document.getElementById('itcl-ocr-busy');
    if(!msg){if(el)el.classList.remove('show');return;}
    if(!el){el=document.createElement('div');el.id='itcl-ocr-busy';el.setAttribute('role','status');el.innerHTML='<div class="ocr-busy-card"><span class="ocr-spin"></span><span class="ocr-busy-msg"></span></div>';document.body.appendChild(el);}
    el.querySelector('.ocr-busy-msg').textContent=msg;el.classList.add('show');
  }
  function toast(msgs){
    if(!msgs.length)return;
    var t=document.getElementById('upload-toast'),m=document.getElementById('upload-toast-msg');
    var text='OCR: '+msgs.join(' | ');
    if(t&&m&&t.offsetParent!==null){
      setTimeout(function(){m.textContent=(m.textContent?m.textContent+' — ':'')+text;t.classList.remove('hidden');},400);
    }else{flash(text);}
  }
  function flash(text){
    var f=document.createElement('div');f.className='itcl-ocr-flash';f.textContent=text;document.body.appendChild(f);
    setTimeout(function(){f.classList.add('out');},5200);setTimeout(function(){f.remove();},5800);
  }
  var IMG_ACCEPT='.png,.jpg,.jpeg,.bmp,.webp,.gif';
  function widenAccept(input){
    var a=input.getAttribute('accept')||'';
    if(a&&a.indexOf('.png')<0&&/\.txt/i.test(a))input.setAttribute('accept',a+','+IMG_ACCEPT);
  }
  function hookInput(input){
    widenAccept(input);
    new MutationObserver(function(){widenAccept(input);}).observe(input,{attributes:true,attributeFilter:['accept']});
    input.addEventListener('change',async function(e){
      if(input.__ocrPass){input.__ocrPass=false;return;}
      var files=Array.from(input.files||[]);
      if(!files.some(isImage))return;
      e.stopImmediatePropagation();
      try{
        var r=await convertFiles(files,overlay);
        overlay(null);
        var dt=new DataTransfer();r.files.forEach(function(f){dt.items.add(f);});
        input.files=dt.files;input.__ocrPass=true;
        input.dispatchEvent(new Event('change',{bubbles:true}));
        toast(r.notes);
      }catch(err){overlay(null);flash('OCR failed: '+err.message);}
    },true);
  }
  function hookZone(zone){
    zone.addEventListener('drop',async function(e){
      if(e.__ocrPass)return;
      var files=Array.from((e.dataTransfer&&e.dataTransfer.files)||[]);
      if(!files.some(isImage))return;
      e.preventDefault();e.stopImmediatePropagation();
      zone.classList.remove('dragover');
      try{
        var r=await convertFiles(files,overlay);
        overlay(null);
        var dt=new DataTransfer();r.files.forEach(function(f){dt.items.add(f);});
        var ev=new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:dt});
        ev.__ocrPass=true;zone.dispatchEvent(ev);
        toast(r.notes);
      }catch(err){overlay(null);flash('OCR failed: '+err.message);}
    },true);
  }
  function updateFormatsLabel(){
    var p=document.getElementById('upload-formats');
    if(p&&!/screenshot/i.test(p.textContent))p.textContent=p.textContent.replace(/\s*$/,'')+' · screenshots (PNG/JPG) are read by OCR';
  }

  window.ITCL_OCR={recognize:recognize,convertFiles:convertFiles};

  function init(){
    var input=document.getElementById('file-input');if(input)hookInput(input);
    var zone=document.getElementById('upload-zone');if(zone)hookZone(zone);
    updateFormatsLabel();
    var p=document.getElementById('upload-formats');
    if(p)new MutationObserver(updateFormatsLabel).observe(p,{childList:true,characterData:true,subtree:true});
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
