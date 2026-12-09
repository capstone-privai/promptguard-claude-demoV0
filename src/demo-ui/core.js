
var META={PASSWORD:{bg:'#FFE8D6',fg:'#9A3412'},API_KEY:{bg:'#EDE7FF',fg:'#5B21B6'},TOKEN:{bg:'#E0ECFF',fg:'#1E40AF'},JWT:{bg:'#DCEFFC',fg:'#075985'},GITHUB_TOKEN:{bg:'#E5E7EB',fg:'#1F2937'},AWS_KEY:{bg:'#FEF3C7',fg:'#854D0E'},SECRET:{bg:'#FCE7F3',fg:'#9D174D'},PRIVATE_KEY:{bg:'#FDE2E2',fg:'#991B1B'},SLACK_TOKEN:{bg:'#E0F2F1',fg:'#115E59'},CREDENTIAL:{bg:'#EEF0F3',fg:'#374151'}};
var RULES=[
{id:'url_credential',type:'PASSWORD',pri:5.5,tail:1,strong:true,re:/\b[a-z][a-z0-9+.-]*:\/\/[^:\s\/@]+:([^@\s]+)@/gi,det:['CredSweeper · URL Credentials','자체 규칙 · url_credential']},
{id:'jwt',type:'JWT',pri:8,tail:0,strong:true,re:/(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g,det:['CredSweeper · JSON Web Token','gitleaks · jwt']},
{id:'github_pat',type:'GITHUB_TOKEN',pri:7,tail:0,strong:true,re:/\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})/g,det:['gitleaks · github-pat','자체 규칙 · github_token']},
{id:'aws_access_key',type:'AWS_KEY',pri:7,tail:0,strong:true,re:/\b(AKIA[0-9A-Z]{16})\b/g,det:['gitleaks · aws-access-token','CredSweeper · AWS Key']},
{id:'openai_key',type:'API_KEY',pri:6,tail:0,strong:true,re:/\b(sk-[A-Za-z0-9_-]{20,})/g,det:['gitleaks · openai-api-key','자체 규칙 · openai_key']},
{id:'bearer',type:'TOKEN',pri:5,tail:0,strong:true,re:/Authorization:\s*Bearer\s+([A-Za-z0-9._~+\/=-]{32,})/gi,det:['CredSweeper · Bearer Authorization']},
{id:'hex_key',type:'SECRET',pri:4,tail:0,strong:false,re:/\b[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN)\s*[=:]\s*["']?([0-9a-fA-F]{32,64})\b/gi,det:['자체 규칙 · hex_key (16진수 키)']},
{id:'password_assignment',type:'PASSWORD',pri:4,tail:0,strong:false,re:/\b[A-Za-z0-9_]*(?:PASSWORD|PASSWD|PWD)\s*[=:]\s*["']?([^\s"',;]+)/gi,det:['CredSweeper · Password','자체 규칙 · password_assignment']},
{id:'key_assignment',type:'API_KEY',pri:3,tail:0,strong:false,re:/\b[A-Za-z0-9_]*(?:API_?KEY|SECRET|TOKEN)\s*[=:]\s*["']?([A-Za-z0-9_\-]{16,})/gi,det:['CredSweeper · API/Key']}];
var PREFIX=['sk-','ghp_','github_pat_','AKIA','eyJ'];
var CUE_W=['password','passwd','passphrase','pass','pwd','secret','token','credential','bearer','auth','authorization','authentication'];
var CUE_B=['api key','access key','private key'];

function pad(n){return (n<10?'0':'')+n;}
function longSample(){var L=['배포 로그 일부야. 실패 원인 좀 찾아줘.'];
for(var i=0;i<36;i++)L.push('2026-11-26T09:'+pad(i)+':12Z INFO worker-'+(i%4)+' job='+(1000+i)+' status=ok duration='+(120+i*7)+'ms');
L.splice(19,0,'HOST=db.internal','PORT=5432','DB_PASSWORD="9j3#Fki2wQ"','USER=orders_app','TIMEOUT=5');
L.push('$ git remote -v');L.push('origin https://deploy-bot:ghp_Q7m2Kx9LpR4tV8wZ1nB6yC3dF5hJ0sA2eG4i@github.com/acme/orders.git (fetch)');
return L.join('\n');}
var SAMPLES=[
{label:'DB 오류 디버깅',text:'배포 후 주문 API가 500을 내요. 원인 좀 봐줘.\nDATABASE_URL=postgres://orders_admin:Xk9#vR2!mQ7z@db.internal.example:5432/orders\nREDIS_PASSWORD=Tq8vN3pLw2Zs\npsql: FATAL: password authentication failed for user "orders_admin"'},
{label:'키가 섞인 설정',text:'.env 이렇게 넣었는데 호출이 401이 나요.\nOPENAI_API_KEY=sk-proj-a8F3kL9mQ2xZ7vB1nR4tY6wE0pU5\nGITHUB_TOKEN=ghp_Q7m2Kx9LpR4tV8wZ1nB6yC3dF5hJ0sA2eG4i\nAWS_ACCESS_KEY_ID=AKIAQ3EGUZ7TMV2KXW4N\ncurl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.N7d2kq9Zp3xWv8LmT1rY6sB4hC0fG5jA" https://api.internal.example/v1/me'},
{label:'거르기 · Verifier',text:'README 예시랑 스테이징 설정이 섞여 있어.\nDB_PASSWORD=changeme\nAPI_KEY=your-api-key-here\nSMTP_PASSWORD=${SMTP_PASSWORD}\nCACHE_SECRET=0000000000000000\nMYSQL_PWD=orders2024\nSTAGING_DB_PASSWORD=hU7$kq2Wz9Lm'},
{label:'셸 명령',text:'DB 접속이 안 돼. 이렇게 했어.\nmysql -h db.internal -u orders_app -pS3cr3tPass! orders\nPGPASSWORD=Vn4!kq8Zr2Lx psql -h db.internal -U app\ncurl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.N7d2kq9Zp3xWv8LmT1rY6sB4hC0fG5jA" https://api.internal.example/v1/me'},
// 규칙 모듈은 못 잡고 ML만 잡는 글이에요: KEY=값 모양이 없고 값이 문장이나 명령 안에 있어요. 규칙만 모드에서는 0개가 잡혀요.
{label:'문장 속 비밀번호',text:'운영 DB 비밀번호는 Tq8#vLm2Zx4p 로 바뀌었어요. 배포 전에 확인해 주세요.\norders_admin 계정, 암호 Wd5!nRk9Gy3s (다음 주에 바꿀 예정)\n\nsshpass Hb7@cJf6Uq1e ssh deploy@demo-db.internal'},
{label:'긴 로그 (2,000자+)',text:longSample()}];

function isCue(line){var w=line.replace(/([a-z0-9])([A-Z])/g,'$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
if(w.some(function(x){return CUE_W.indexOf(x)>=0;}))return true;var j=' '+w.join(' ')+' ';
if(CUE_B.some(function(b){return j.indexOf(' '+b+' ')>=0;}))return true;return /(비밀번호|비번|토큰|인증|시크릿)/.test(line);}
function lines(t){var out=[],p=0;t.split('\n').forEach(function(l){out.push({s:p,e:p+l.length,text:l});p+=l.length+1;});return out;}
function mlPlan(t){var L=lines(t);if(t.length<=2000)return {mode:'full',sent:t.length,L:L};
var cue=[];L.forEach(function(l,i){if(isCue(l.text))cue.push(i);});
if(!cue.length)return {mode:'none',sent:0,L:L};
var win=[];cue.forEach(function(i){var a=Math.max(0,i-2),b=Math.min(L.length-1,i+2);var last=win[win.length-1];if(last&&a<=last[1]+1)last[1]=Math.max(last[1],b);else win.push([a,b]);});
var ranges=win.map(function(w){return [L[w[0]].s,L[w[1]].e];});var sent=ranges.reduce(function(s,r){return s+r[1]-r[0];},0);
if(sent>6000)return {mode:'skip',sent:sent,L:L};
return {mode:'part',sent:sent,ranges:ranges,cues:cue.length,L:L};}
function inML(P,s){if(P.mode==='full')return true;if(P.mode!=='part')return false;return P.ranges.some(function(r){return s>=r[0]&&s<r[1];});}

function feats(v){var len=v.length,f={},i;for(i=0;i<len;i++)f[v[i]]=(f[v[i]]||0)+1;var H=0;for(var k in f){var p=f[k]/len;H-=p*Math.log2(p);}
var up=0,lo=0,dg=0,sp=0;for(i=0;i<len;i++){var c=v[i];if(/[A-Z]/.test(c))up++;else if(/[a-z]/.test(c))lo++;else if(/[0-9]/.test(c))dg++;else sp++;}
var cls=(up?1:0)+(lo?1:0)+(dg?1:0)+(sp?1:0);var pre=PREFIX.filter(function(p){return v.indexOf(p)===0;})[0]||null;
var vref=/^\$\{.*\}$|^\$[A-Z_]+$|^<.*>$|^%\(.*\)s$/.test(v);var dummy=!vref&&/(example|changeme|your|here|dummy|sample|xxx|placeholder|redacted)/i.test(v);
return {len:len,H:H,cls:cls,pre:pre,vref:vref,dummy:dummy};}
function sig(z){return 1/(1+Math.exp(-z));}
function mlScore(F){return sig(-5+1.4*F.H+0.05*Math.min(F.len,64)+0.8*(F.cls-1)+(F.pre?2:0)-((F.vref||F.dummy)?7:0));}
function vScore(F,cue){return sig(-3+1.0*F.H+0.8*(F.cls-1)+(cue?1.5:0)+(F.pre?3:0)-((F.vref||F.dummy)?6:0));}

function analyze(t,mlTh,vTh){
var P=mlPlan(t),cands=[],m;
RULES.forEach(function(r){r.re.lastIndex=0;while((m=r.re.exec(t))){var v=m[1];if(!v)continue;var e=m.index+m[0].length-r.tail,s=e-v.length;cands.push({s:s,e:e,rule:r});}});
cands.sort(function(a,b){return a.s-b.s;});
var cl=[];cands.forEach(function(c){var last=cl[cl.length-1];if(last&&c.s<last.e){last.e=Math.max(last.e,c.e);if(last.rules.indexOf(c.rule)<0)last.rules.push(c.rule);}else cl.push({s:c.s,e:c.e,rules:[c.rule]});});
var cnt={},reg={},items=[];
cl.forEach(function(c,i){
var top=c.rules.slice().sort(function(a,b){return b.pri-a.pri;})[0],v=t.slice(c.s,c.e),F=feats(v);
var line=P.L.filter(function(l){return c.s>=l.s&&c.s<=l.e;})[0]||{s:0,e:t.length,text:t};
var it={id:'c'+i,s:c.s,e:c.e,value:v,type:top.type,top:top,rules:c.rules,F:F,line:line,plan:P};
var det=[];c.rules.forEach(function(r){r.det.forEach(function(d){if(det.indexOf(d)<0)det.push(d);});});it.det=det;
it.inML=inML(P,c.s);it.ml=mlScore(F);it.mlHit=it.inML&&it.ml>=mlTh;
it.filtered=F.vref?'변수 참조':F.dummy?'더미 값':null;
var strongRule=c.rules.filter(function(r){return r.strong;})[0];
it.strong=!it.filtered&&(!!strongRule||it.mlHit);
it.strongWhyShort=strongRule?'형식이 확실한 규칙('+strongRule.id+')':it.mlHit?'규칙과 ML 모두 걸림':'';it.strongWhyLong=strongRule?'형식이 확실한 규칙('+strongRule.id+')에 걸려서':'규칙과 ML에 모두 걸려서';it.filteredAs=it.filtered==='더미 값'?'더미 값으로':'변수 참조로';
it.weakWhy=it.inML?'규칙만 잡고 ML 점수가 임계값 미만':'규칙만 잡았고 ML에는 보내지 않은 줄';
it.verify=!it.filtered&&!it.strong;it.cueKey=isCue(line.text);it.vs=vScore(F,it.cueKey);
it.act=it.filtered?'KEEP':it.strong?'MASK':(it.vs>=vTh?'MASK':'KEEP');
it.ph=null;if(it.act==='MASK'){var key=top.type+'|'+v;if(!reg[key]){cnt[top.type]=(cnt[top.type]||0)+1;reg[key]='['+top.type+'_'+cnt[top.type]+']';}it.ph=reg[key];}
items.push(it);});
return {items:items,plan:P};}

function ctx(t,it,rep){var l=it.line,a=Math.max(l.s,it.s-44),b=Math.min(l.e,it.e+36);var pre=(a>l.s?'…':'')+t.slice(a,it.s),post=t.slice(it.e,b)+(b<l.e?'…':'');return {before:pre+it.value+post,after:pre+rep+post};}
function preview(v){return v.length<=6?v[0]+'•••':v.slice(0,3)+'•'.repeat(Math.min(8,v.length-5))+v.slice(-2);}
function bar(p,th,dark){return {hasBar:true,barLabel:p.toFixed(2)+' / 임계값 '+th.toFixed(2),barStyle:'position:absolute;left:0;top:0;bottom:0;border-radius:4px;width:'+Math.round(p*100)+'%;background:'+(dark?'#C2410C':'#9CA3AF'),thStyle:'position:absolute;top:-4px;bottom:-4px;width:2px;background:#15171A;left:'+Math.round(th*100)+'%'};}

function planText(P,len){if(P.mode==='full')return '입력 '+len.toLocaleString()+'자 · 2,000자 이하라 규칙 기반과 ML 기반 detector 모두 전체를 받아요.';
if(P.mode==='part')return '입력 '+len.toLocaleString()+'자 · 2,000자를 넘어서 규칙 기반은 전체를, ML 기반은 단서 줄 '+P.cues+'개와 앞뒤 2줄('+P.sent.toLocaleString()+'자)만 받아요.';
if(P.mode==='none')return '입력 '+len.toLocaleString()+'자 · 2,000자를 넘는데 단서 줄이 없어서 ML은 읽지 않고 규칙 기반만 검사해요.';
return '입력 '+len.toLocaleString()+'자 · 보낼 구간 합이 6,000자를 넘어 ML은 건너뛰고 규칙 기반만 검사해요.';}

var KIND={hit:['#FBE3D3','#C2410C','#7C2D12','solid'],pass:['#FFFFFF','#15171A','#15171A','solid'],miss:['#F4F5F7','#6B7280','#374151','solid'],off:['#FFFFFF','#C7CBD1','#6B7280','dashed'],drop:['#FDE2E2','#B91C1C','#7F1D1D','solid'],keep:['#EEF0F3','#4B5563','#1F2937','solid']};
var BADGE={hit:['#C2410C','#FFFFFF'],pass:['#15171A','#FFFFFF'],miss:['#E5E7EB','#374151'],off:['#F4F5F7','#4B5563'],drop:['#B91C1C','#FFFFFF'],keep:['#4B5563','#FFFFFF'],amber:['#FEF3C7','#854D0E']};
function node(kind,badge,sub,bk,custom,h){var k=custom||KIND[kind];var b=BADGE[bk||kind]||[custom[2],'#FFFFFF'];
return {badge:badge,sub:sub,style:'box-sizing:border-box;height:'+(h||96)+'px;border-radius:10px;padding:9px 11px;display:flex;flex-direction:column;justify-content:flex-start;gap:4px;overflow:hidden;background:'+k[0]+';border:1.5px '+k[3]+' '+k[1]+';color:'+k[2],
badgeStyle:'font-size:11px;font-weight:500;padding:1px 7px;border-radius:999px;white-space:nowrap;align-self:flex-start;background:'+b[0]+';color:'+b[1]};}
function edge(on,drop){return on?{s:drop?'#B91C1C':'#15171A',d:'0',m:drop?'url(#pgArrDrop)':'url(#pgArrOn)'}:{s:'#C7CBD1',d:'5 4',m:'url(#pgArrOff)'};}
function shortMods(it){var o=[];it.det.forEach(function(d){var n=d.split(' · ')[0];if(o.indexOf(n)<0)o.push(n);});return o;}

function diagram(it,t,mlTh,vTh){
var P=it.plan,mask=it.act==='MASK',mods=shortMods(it);
var origSub=P.mode==='full'?t.length.toLocaleString()+'자 · ML에도 전체':P.mode==='part'?t.length.toLocaleString()+'자 · ML엔 단서 줄 ±2줄만':t.length.toLocaleString()+'자 · ML 건너뜀';
var n={};
n.orig=node('pass','입력',origSub);
var MODS=['CredSweeper','gitleaks','자체 규칙'],hitM={};MODS.forEach(function(md){hitM[md]=it.det.filter(function(d){return d.indexOf(md+' · ')===0;}).map(function(d){return d.split(' · ')[1];});});
function modNode(md){var r=hitM[md];return r.length?node('hit','걸림',r.join(', '),null,null,64):node('miss','안 걸림','맞는 규칙 없음',null,null,64);}
n.cs=modNode('CredSweeper');n.gl=modNode('gitleaks');n.own=modNode('자체 규칙');
n.ml=it.inML?(it.mlHit?node('hit','걸림','span 점수 '+it.ml.toFixed(2)+' ≥ '+mlTh.toFixed(2)):node('miss','안 걸림','span 점수 '+it.ml.toFixed(2)+' < '+mlTh.toFixed(2))):node('off','안 보냄',P.mode==='part'?'이 줄은 단서 줄 범위 밖':'이번 입력은 ML 생략');
n.ml.style=n.ml.style.replace('height:96px','height:76px');
n.filter=it.filtered?node('drop','제외',it.filtered+'라 후보에서 뺌'):it.strong?node('pass','확실한 후보',it.strongWhyShort):node('pass','애매한 후보','규칙만 걸림 → 2차 검증','amber');
n.ver=it.verify?(mask?node('hit','비밀값 '+it.vs.toFixed(2),'P(비밀값) ≥ '+vTh.toFixed(2)+' → 가림'):node('keep','아님 '+it.vs.toFixed(2),'P(비밀값) < '+vTh.toFixed(2)+' → 원문 유지')):node('off','안 거침','애매한 후보만 여기로');
n.strong=it.strong?node('hit','바로 가림','Verifier 없이 바로 가림'):node('off','해당 없음','확실한 후보만 이 길로');
var m=META[it.type];
n.result=mask?node('pass','가림',it.ph,null,[m.bg,m.fg,m.fg,'solid']):node('keep','원문 유지',preview(it.value));
n.fg=node('pass','통과','오류 검사');
n.model=node('pass','도착',mask?it.ph+'만 봄':'원문 값 그대로');
var e={oc:edge(true),og:edge(true),oo:edge(true),om:edge(it.inML),ic:edge(hitM['CredSweeper'].length>0),ig:edge(hitM['gitleaks'].length>0),io:edge(hitM['자체 규칙'].length>0),im:edge(it.mlHit),
b1:edge(it.verify),b0:edge(!!it.filtered,true),b2:edge(it.strong),
j1:edge(it.verify),j0:edge(!!it.filtered,true),j2:edge(it.strong)};
var mlPart=it.inML?(it.mlHit?'ML에서도 걸렸어요(span 점수 '+it.ml.toFixed(2)+').':'ML에서는 안 걸렸어요(span 점수 '+it.ml.toFixed(2)+' < '+mlTh.toFixed(2)+').'):'ML에는 보내지 않았어요('+(P.mode==='part'?'단서 줄 범위 밖':'ML 생략')+').';
var tail=it.filtered?' 후보 거르기에서 '+it.filteredAs+' 보고 제외해서 원문 그대로 나가요.':it.strong?' '+it.strongWhyLong+' 확실한 후보 → Verifier 없이 바로 가렸어요: '+it.ph:' 그래서 애매한 후보로 Verifier에 갔고, P(비밀값)='+it.vs.toFixed(2)+(mask?' → 비밀값으로 판정해 가렸어요: '+it.ph:' → 비밀값이 아니라고 봐서 원문 그대로 나가요.');
var hitL=MODS.filter(function(md){return hitM[md].length;}),missL=MODS.filter(function(md){return !hitM[md].length;});
var summary=(missL.length?'규칙 기반에서는 '+hitL.join(' · ')+'에 걸리고 '+missL.join(' · ')+'에는 안 걸렸어요.':'규칙 기반 세 모듈(CredSweeper · gitleaks · 자체 규칙)에 모두 걸렸어요.')+' '+mlPart+tail;
var c=mask?ctx(t,it,it.ph):null;
var cmd=it.type==='PASSWORD'?'mysql -u app -p':'curl -H "Authorization: Bearer ';var cmdT=it.type==='PASSWORD'?'':'" …';
return {n:n,e:e,summary:summary,mlFeed:it.inML?(P.mode==='part'?'일부':'전체'):'안 보냄',
dropLine:'position:absolute;left:-2px;right:-2px;top:11px;border-top:2px '+(it.filtered?'solid #B91C1C':'dashed #C7CBD1'),
dropLabel:'position:absolute;left:50%;top:0;transform:translateX(-50%);font-size:11px;font-weight:500;padding:2px 8px;border-radius:999px;white-space:nowrap;'+(it.filtered?'background:#FDE2E2;color:#7F1D1D;border:1px solid #B91C1C':'background:#FFFFFF;color:#6B7280;border:1px dashed #C7CBD1'),
hasDiff:mask,before:c?c.before:'',after:c?c.after:'',hasBack:mask,backIn:cmd+it.ph+cmdT,
aria:summary};}

