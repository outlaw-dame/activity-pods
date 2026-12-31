import { appendFileSync, existsSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.env.PM2_IPC_PROOF_DIR || '';
const mode = process.env.PM2_IPC_PROOF_MODE || '';
if (process.env.NODE_ENV !== 'test' || dir !== '/pm2-ipc-proof' || !['idle', 'exit', 'signal', 'hold'].includes(mode)) {
  throw new Error('PM2 IPC proof requires its disposable fixture');
}

const marker = (name: string) => join(dir, name);
let timer: ReturnType<typeof setInterval> | null = null;
let stopTask: Promise<void> | null = null;
let ticks = 0;
export default {
  name: 'p1.pm2IpcProof',
  started() {
    // The controller can distinguish the old and restarted broker processes.
    writeFileSync(marker('ticks'), '0');
    appendFileSync(marker('ready'), `${process.pid}\n`);
    timer = setInterval(() => {
      ticks += 1;
      writeFileSync(marker('ticks'), String(ticks));
      if (!existsSync(marker('go'))) return;
      unlinkSync(marker('go'));
      writeFileSync(marker('terminal-trigger'), mode);
      // These are intentional abnormal exits of the synthetic broker CHILD,
      // never of the launcher or PM2 supervisor being qualified.
      if (mode === 'exit') process.exit(23);
      if (mode === 'signal') process.kill(process.pid, 'SIGKILL');
    }, 100);
  },
  stopped() {
    // Stock supervisor tree signals and launcher forwarding can both arrive.
    if (stopTask) return stopTask;
    if (timer) clearInterval(timer);
    stopTask = (async () => {
      writeFileSync(marker('stop-entered'), '1');
      if (mode === 'hold') await new Promise<void>(resolve => setTimeout(resolve, 5000));
      writeFileSync(marker('stop-finished'), '1');
    })();
    return stopTask;
  }
};
