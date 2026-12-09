'use strict';
// Disposable, network-disabled fixture. The sole SMTP server is local loopback.
// Do not read deployment mail configuration, passwords, reset tokens or accounts.
const assert = require('node:assert/strict');
const net = require('node:net');
const path = require('node:path');
const {createRequire} = require('node:module');
const {ServiceBroker} = require('moleculer');
const MailService = require('moleculer-mail');
const mailRequire = createRequire(require.resolve('moleculer-mail/package.json'));
const expectedVersion = process.argv[2];

async function main() {
  assert.equal(mailRequire('nodemailer/package.json').version, expectedVersion);
  const sessions = [], sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    const session = {from:null, to:[], data:[]};
    sessions.push(session);
    let buffer='', inData=false;
    socket.setEncoding('utf8');
    socket.setTimeout(5000,()=>socket.destroy());
    socket.on('error',()=>{});
    socket.on('close',()=>sockets.delete(socket));
    socket.write('220 fixture.invalid ESMTP\r\n');
    socket.on('data',chunk=>{
      buffer += chunk;
      if(buffer.length>262144){socket.destroy();return;}
      let pos;
      while((pos=buffer.indexOf('\r\n'))>=0){
        const line=buffer.slice(0,pos); buffer=buffer.slice(pos+2);
        if(inData){
          if(line==='.') {inData=false;socket.write('250 queued fixture\r\n');}
          else {session.data.push(line.startsWith('..')?line.slice(1):line);if(session.data.join('').length>262144){socket.destroy();return;}}
        } else if(/^(EHLO|HELO) /i.test(line)) socket.write('250 fixture.invalid\r\n');
        else if(/^MAIL FROM:/i.test(line)){session.from=line;socket.write('250 sender ok\r\n');}
        else if(/^RCPT TO:/i.test(line)){session.to.push(line);socket.write('250 recipient ok\r\n');}
        else if(line==='DATA'){inData=true;socket.write('354 send data\r\n');}
        else if(line==='QUIT'){socket.end('221 bye\r\n');}
        else if(line==='RSET'){socket.write('250 reset\r\n');}
        else socket.write('502 unsupported\r\n');
      }
    });
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  const broker = new ServiceBroker({nodeID:'mail-proof',logger:false,transporter:null,requestTimeout:10000});
  try {
    broker.createService({name:'proof-mail',mixins:[MailService],settings:{
      from:'Papel Fixture <sender@example.invalid>',
      transport:{host:'127.0.0.1',port:server.address().port,secure:false,ignoreTLS:true,connectionTimeout:4000,greetingTimeout:4000,socketTimeout:4000,disableFileAccess:true,disableUrlAccess:true},
      templateFolder:path.resolve(__dirname,'../templates'),
      data:{color:'#112233'}
    }});
    await broker.start();
    const fixture = {title:'Papel synthetic notice',content:'Synthetic notification',contentWithBr:'Synthetic notification',actions:[{caption:'View fixture',link:'https://example.invalid/view'}],color:'#112233'};
    // The installed 1.x mixin exposes send, not the 2.x public render action.
    // Verify actual rendered content on the SMTP wire instead.
    await broker.call('proof-mail.send',{to:'recipient@example.invalid',template:'single-mail',data:fixture});
    await broker.call('proof-mail.send',{to:'reset@example.invalid',subject:'Synthetic reset',text:'https://example.invalid/reset/fixture-only'});
    const delivered=sessions.filter(s=>s.data.length);
    assert.equal(delivered.length,2);
    for(const session of delivered) assert.match(session.from,/sender@example\.invalid/i);
    assert.deepEqual(delivered.map(s=>s.to.length),[1,1]);
    assert.match(delivered[0].to[0],/recipient@example\.invalid/i);
    assert.match(delivered[1].to[0],/reset@example\.invalid/i);
    assert.match(delivered[0].data.join('\n'),/Subject: Papel synthetic notice/i);
    const message=delivered[0].data.join('\n').replace(/=\n/g,'').replace(/=([0-9A-F]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)));
    assert.match(message,/Synthetic notification/);
    assert.match(message,/https:\/\/example\.invalid\/view/);
    assert.match(message,/Content-Type: text\/html/i);
    assert.match(delivered[1].data.join('\n'),/Subject: Synthetic reset/i);
    console.log('Nodemailer '+expectedVersion+': actual Moleculer mail render and two loopback SMTP deliveries passed');
  } finally {
    await broker.stop();
    for(const s of sockets)s.destroy();
    await new Promise(resolve=>server.close(resolve));
  }
}
const watchdog=setTimeout(()=>{console.error('mail proof deadline exceeded');process.exit(1)},30000);
main().catch(error=>{console.error(error);process.exitCode=1}).finally(()=>clearTimeout(watchdog));
