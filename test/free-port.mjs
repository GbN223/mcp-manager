// A port a test can open. Windows reserves whole ranges (about 4 % of 45000-49999 on GitHub's machines), so a number
// picked at random is refused now and then.
import net from 'node:net';

export const freePort = () => new Promise((ok, fail) => {
  const s = net.createServer().once('error', fail).listen(0, '127.0.0.1', () => {
    const { port } = s.address();
    s.close(() => ok(port));
  });
});
