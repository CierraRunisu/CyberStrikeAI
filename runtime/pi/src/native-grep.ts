// Run Pi's unmodified grep inside the host's managed process/container boundary.
import { createGrepTool } from '@earendil-works/pi-coding-agent';
const controller = new AbortController();
process.on('SIGTERM', () => controller.abort());
try {
  const chunks: Buffer[] = []; let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > 2 * 1024 * 1024) throw new Error('Native grep input exceeds limit');
    chunks.push(Buffer.from(chunk));
  }
  const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!request || typeof request.cwd !== 'string' || typeof request.arguments?.pattern !== 'string') throw new Error('Invalid native grep request');
  const result = await createGrepTool(request.cwd).execute('host-native-grep', request.arguments, controller.signal);
  process.stdout.write("CSAI_NATIVE_GREP_V1 "+JSON.stringify(result)+"\n");
} catch (error) {
  process.stdout.write("CSAI_NATIVE_GREP_V1 "+JSON.stringify({ content:[{type:'text',text:error instanceof Error ? error.message : String(error)}],isError:true })+"\n");
}
