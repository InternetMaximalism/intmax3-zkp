'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('fs'),vm=require('vm'),path=require('path');
const source=fs.readFileSync(path.join(__dirname,'../../hosting/wallet/wallet-relay.js'),'utf8');
const hash='0x'+'ab'.repeat(32),sender='0x'+'12'.repeat(20);
const {depositTicketParams}=require('../../hosting/wallet/wallet-ticket-store');
function route(name,end,extra){let handler;const context={app:{post:(_,fn)=>handler=fn},reqChannel:()=>7,withLock:(_,fn)=>Promise.resolve().then(fn),...extra};vm.createContext(context);vm.runInContext(source.slice(source.indexOf(`app.post('${name}'`),source.indexOf(end,source.indexOf(`app.post('${name}'`))),context);return body=>new Promise(resolve=>handler({body},{status(n){this.code=n;return this;},json(value){resolve({status:this.code||200,value});}}));}
test('lost claim-confirm response retries the archived exact transaction without touching a later withdrawal',async()=>{
 const newer={id:'new',status:'claim_pending'},done={id:'old',type:'partial_withdrawal',status:'settle_done',steps:{claim:{txHash:hash}}};
 let writes=0;
 const request=route('/api/pw-claim-confirm','// ─── Ticket endpoints',{findActiveTicket:()=>newer,readTickets:()=>[newer],readHistory:()=>[done],upsertTicket:()=>writes++});
 for(let i=0;i<3;i++){const result=await request({txHash:hash.toUpperCase().replace('0X','0x')});assert.equal(result.status,200);assert.equal(result.value.ok,true);}
 assert.equal(writes,0);assert.equal(newer.status,'claim_pending');
 assert.equal((await request({txHash:'0x'+'cd'.repeat(32)})).status,409);
});
test('completed deposit ticket replay returns the original and never creates another pending ticket',async()=>{
 let writes=0;const done={id:'old',type:'deposit',status:'import_done',params:{txHash:hash}};
 const request=route('/api/ticket/deposit','// Static wallet files',{depositTicketParams,readTickets:()=>[],readHistory:()=>[done],findActiveTicket:()=>({id:'new'}),upsertTicket:()=>writes++});
 for(let i=0;i<3;i++){const result=await request({txHash:hash,amount:'1',depositor:sender,recipientSlot:0});assert.equal(result.status,200);assert.equal(result.value.id,'old');assert.equal(result.value.status,'import_done');}
 assert.equal(writes,0);
});

test('a deposit ticket stores one legal shape per field and nothing else',async()=>{
 const saved=[];
 const request=route('/api/ticket/deposit','// Static wallet files',{depositTicketParams,crypto:require('crypto'),readTickets:()=>[],readHistory:()=>[],findActiveTicket:()=>undefined,upsertTicket:(_,t)=>{saved.push(t);return t;}});
 const good={amount:'1000000000000000',depositor:sender,txHash:hash,recipientSlot:3,tokenIndex:0};
 const bad=[
  {...good,amount:'<img src=x onerror=alert(1)>'},{...good,amount:'1e18'},{...good,amount:'-1'},{...good,amount:'0x10'},{...good,amount:''},{...good,amount:'9'.repeat(79)},{...good,amount:{toString:()=>'1'}},{...good,amount:1.5},
  {...good,depositor:'x'},{...good,depositor:sender+'<b>'},{...good,depositor:[sender]},
  {...good,txHash:'<script>'},{...good,txHash:hash+'00'},{...good,txHash:[hash]},
  {...good,recipientSlot:'<i>'},{...good,recipientSlot:-1},{...good,recipientSlot:{}},
 ];
 for(const body of bad){const result=await request(body);assert.equal(result.status,400,JSON.stringify(body));}
 assert.equal(saved.length,0);
 const result=await request(good);
 assert.equal(result.status,200);
 assert.deepEqual(saved[0].params,{amount:good.amount,depositor:sender,recipientSlot:3,txHash:hash,tokenIndex:0});
 assert.deepEqual(depositTicketParams({amount:7,depositor:sender,txHash:hash}),{amount:'7',depositor:sender,recipientSlot:0,txHash:hash});
});

test('the wallet page writes ticket fields as text, never as markup',()=>{
 const page=fs.readFileSync(path.join(__dirname,'../../hosting/wallet/wallet-live.html'),'utf8');
 const sinks=page.split('\n').filter(line=>/\.innerHTML\s*\+?=/.test(line)).map(line=>line.trim());
 for(const line of sinks)assert.match(line,/\.innerHTML = '[^']*';$/,line);
 assert.equal(/insertAdjacentHTML|outerHTML|document\.write/.test(page),false);
});

test('completed archive repairs a crash between archive and active ticket writes; full settlement is retained beyond TTL',()=>{
 const files=new Map(),context={wc:(_,f)=>f,readTicketsFile:f=>structuredClone(files.get(f)||[]),writeTicketsFile:(f,v)=>files.set(f,structuredClone(v))};
 vm.createContext(context);const start=source.indexOf('const TICKET_FILE'),end=source.indexOf('// The rollup address',start);vm.runInContext(source.slice(start,end),context);
 const pending={id:'a',type:'deposit',status:'l1_done',params:{},updatedAt:0};
 context.upsertTicket(7,pending);
 const done={...pending,status:'import_done'};context.archiveTicket(7,done);
 assert.equal(context.readTickets(7)[0].status,'import_done');
 assert.equal(context.findActiveTicket(7,'deposit'),undefined);
 context.upsertTicket(7,{id:'full',type:'full_withdrawal',status:'settle_done',params:{}});
 for(const values of files.values())for(const t of values)t.updatedAt=0;
 context.upsertTicket(7,{id:'b',type:'deposit',status:'l1_done',params:{}});
 assert.equal(context.findActiveTicket(7,'full_withdrawal').id,'full');
});

// ── hunt-3 H5-03 / H5-04 ───────────────────────────────────────────────────────────────────────
test('H5-03: a payout awaiting its recipient never hides the withdrawal in progress; each pull confirms its own ticket',async()=>{
 const files=new Map(),context={wc:(_,f)=>f,readTicketsFile:f=>structuredClone(files.get(f)||[]),writeTicketsFile:(f,v)=>files.set(f,structuredClone(v))};
 vm.createContext(context);const start=source.indexOf('const TICKET_FILE'),end=source.indexOf('// The rollup address',start);vm.runInContext(source.slice(start,end),context);
 const claimOf=who=>({recipient:who,to:'0x'+'aa'.repeat(20),data:'0x2e1a7d4d',afterBlock:'0x1'});
 const a='0x'+'a1'.repeat(20),b='0x'+'b2'.repeat(20);
 context.upsertTicket(7,{id:'squat',type:'partial_withdrawal',status:'claim_pending',params:{claim:claimOf(a)},steps:{}});
 assert.equal(context.findActiveTicket(7,'partial_withdrawal').id,'squat','alone, it is still the ticket a replay or a claim finds');
 context.upsertTicket(7,{id:'running',type:'partial_withdrawal',status:'settle_pending',params:{},steps:{}});
 assert.equal(context.findActiveTicket(7,'partial_withdrawal').id,'running');
 context.upsertTicket(7,{id:'running',type:'partial_withdrawal',status:'claim_pending',params:{claim:claimOf(b)},steps:{}});
 // The second recipient pulls: its ticket is completed, the first one is untouched.
 const pull={hash,from:b,to:'0x'+'aa'.repeat(20),input:'0x2e1a7d4d',value:'0x0',blockHash:'0xb'};
 const answers={eth_getTransactionReceipt:{status:'0x1',transactionHash:hash,blockHash:'0xb',blockNumber:'0x2'},eth_getTransactionByHash:pull,eth_getBlockByNumber:{hash:'0xb'}};
 const realRequire=require;
 const request=route('/api/pw-claim-confirm','// ─── Ticket endpoints',{readTickets:context.readTickets,readHistory:context.readHistory,upsertTicket:context.upsertTicket,RPC:'rpc',setTimeout,
  require:name=>/api\/lib\/cli$/.test(name)?{sh:(_bin,args)=>JSON.stringify(answers[args[1]])}:realRequire(path.join(__dirname,'../../hosting/wallet',name))});
 const result=await request({txHash:hash});
 assert.equal(result.status,200,JSON.stringify(result.value));
 assert.deepEqual(context.readTickets(7).map(t=>[t.id,t.status]),[['squat','claim_pending'],['running','settle_done']]);
 // A pull that pays neither pending payout confirms nothing.
 answers.eth_getTransactionByHash={...pull,from:'0x'+'c3'.repeat(20)};
 const other='0x'+'ef'.repeat(32);answers.eth_getTransactionReceipt.transactionHash=other;answers.eth_getTransactionByHash.hash=other;
 assert.equal((await request({txHash:other})).status,409);
 assert.equal(context.readTickets(7)[0].status,'claim_pending');
});

test('H5-04: a pending deposit ticket holds only its own depositor',async()=>{
 const squatter='0x'+'55'.repeat(20);const saved=[{id:'dep_squat',type:'deposit',status:'l1_done',params:{depositor:squatter,txHash:'0x'+'99'.repeat(32)}}];
 const isTerminal=t=>t.status==='import_done';
 const request=route('/api/ticket/deposit','// Static wallet files',{depositTicketParams,crypto:require('crypto'),isTerminal,readTickets:()=>saved,readHistory:()=>[],upsertTicket:(_,t)=>{saved.push(t);return t;}});
 const mine=await request({amount:'1',depositor:sender,txHash:hash,recipientSlot:0});
 assert.equal(mine.status,200,JSON.stringify(mine.value));assert.equal(mine.value.params.depositor,sender);
 // The same depositor (any letter case) still has one pending ticket at a time.
 const second=await request({amount:'1',depositor:sender.toUpperCase().replace('0X','0x'),txHash:'0x'+'cd'.repeat(32),recipientSlot:0});
 assert.equal(second.status,409);assert.equal(second.value.ticket.id,mine.value.id);
});

test('H5-03/H5-04: the page picks the connected account\'s ticket',()=>{
 const page=fs.readFileSync(path.join(__dirname,'../../hosting/wallet/wallet-live.html'),'utf8');
 const start=page.indexOf('function isTerminalTicket('),end=page.indexOf('function guard(',start);
 const me='0x'+'Ab'.repeat(20),other='0x'+'cd'.repeat(20);
 const context={walletAccount:me.toLowerCase(),activeTickets:[
  {id:'d-other',type:'deposit',status:'l1_done',params:{depositor:other}},
  {id:'p-other',type:'partial_withdrawal',status:'claim_pending',params:{recipient:other}},
 ]};
 vm.createContext(context);vm.runInContext(page.slice(start,end),context);
 assert.equal(context.ticketOfType('deposit'),undefined,'a stranger\'s deposit ticket is not resumed');
 assert.equal(context.ticketOfType('partial_withdrawal'),undefined,'a stranger\'s unclaimed payout does not block this user');
 context.activeTickets.push({id:'d-mine',type:'deposit',status:'l1_done',params:{depositor:me}},
  {id:'p-run',type:'partial_withdrawal',status:'settle_pending',params:{recipient:other}});
 assert.equal(context.ticketOfType('deposit').id,'d-mine');
 assert.equal(context.ticketOfType('partial_withdrawal').id,'p-run','the withdrawal in progress is shown to everyone');
 context.activeTickets.push({id:'p-mine',type:'partial_withdrawal',status:'claim_pending',params:{recipient:me}});
 assert.equal(context.ticketOfType('partial_withdrawal').id,'p-mine','this account\'s payout comes first');
 context.walletAccount=null;
 assert.equal(context.ticketOfType('deposit'),undefined);
 assert.equal(context.ticketOfType('partial_withdrawal').id,'p-run');
 // Receiving a payout reads the claim from this account's ticket, not from the channel-wide route.
 assert.match(page,/mine\.status === 'claim_pending' && mine\.params && mine\.params\.claim\s*\? \{ claim: mine\.params\.claim \}/);
 assert.match(page,/await ensureWallet\(\);[^\n]*\n\s*const pendingDeposit = ticketOfType\('deposit'\);/);
});

test('K4-09: the wait for an unknown payout hash does not hold the channel lock', async () => {
  let locked = false; const waitedUnderLock = [];
  const pendingPayout = { id: 'p', type: 'partial_withdrawal', status: 'claim_pending', params: { claim: {} }, steps: {} };
  const request = route('/api/pw-claim-confirm', '// ─── Ticket endpoints', {
    readTickets: () => [pendingPayout], readHistory: () => [], upsertTicket: () => {}, RPC: 'rpc',
    withLock: async (_ch, fn) => { locked = true; try { return await fn(); } finally { locked = false; } },
    setTimeout: (fn) => { waitedUnderLock.push(locked); setImmediate(fn); },
    require: (name) => (/api\/lib\/cli$/.test(name) ? { sh: () => 'null' } : assert.fail('unexpected require ' + name)),
  });
  const result = await request({ txHash: '0x' + 'cd'.repeat(32) });
  assert.equal(result.status, 409);
  assert.match(result.value.error, /not mined yet/);
  assert.equal(waitedUnderLock.length, 12);
  assert.ok(waitedUnderLock.every((held) => held === false), 'every 5 s wait ran outside the lock');
});
