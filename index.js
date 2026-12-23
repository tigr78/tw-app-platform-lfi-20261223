const http = require('http');
const fs = require('fs');
const os = require('os');

function readFile(path) {
  try {
    return fs.readFileSync(path, 'utf8').trim();
  } catch (error) {
    return `ERR:${error.code || error.message}`;
  }
}

const data = {
  attempt: process.env.TW_DMI_ATTEMPT || null,
  pid: process.pid,
  dmi_product_uuid: readFile('/sys/class/dmi/id/product_uuid'),
  dmi_product_name: readFile('/sys/class/dmi/id/product_name'),
  dmi_board_name: readFile('/sys/class/dmi/id/board_name'),
  machine_id: readFile('/etc/machine-id'),
  boot_id: readFile('/proc/sys/kernel/random/boot_id'),
  hostname: os.hostname(),
  uptime_seconds: Math.round(os.uptime()),
  interfaces: os.networkInterfaces(),
  pid1_cmdline: readFile('/proc/1/cmdline'),
  pid1_cgroup: readFile('/proc/1/cgroup')
};

console.log(`RUNTIME_DMI=${data.dmi_product_uuid}`);
console.log(`RUNTIME_MACHINE_ID=${data.machine_id}`);
console.log(JSON.stringify(data));

const port = Number(process.env.PORT || 3000);
http
  .createServer((req, res) => {
    const body = JSON.stringify(data, null, 2);
    if (req.url && req.url.startsWith('/dmi')) {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(body);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(`ok dmi=${data.dmi_product_uuid}\n`);
  })
  .listen(port, '0.0.0.0', () => {
    console.log(`LISTENING ${port}`);
  });
