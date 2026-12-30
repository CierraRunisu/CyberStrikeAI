import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function resolveDeterministicBuildId() {
    const fromEnv = String(process.env.CYBERSTRIKE_BUILD_ID || '').trim();
    if (/^[A-Za-z0-9._-]+$/.test(fromEnv)) {
        return fromEnv;
    }
    try {
        const frontendDir = dirname(fileURLToPath(import.meta.url));
        const hash = createHash('sha256');
        const feedDir = (baseDir, prefix) => {
            const entries = readdirSync(baseDir, { recursive: true })
                .map(item => String(item).replaceAll('\\', '/'))
                .filter(item => /\.(?:jsx?|mjs|css|html|json)$/.test(item))
                .sort();
            for (const rel of entries) {
                const raw = readFileSync(resolve(baseDir, rel), 'utf8').replace(/\r\n/g, '\n');
                hash.update(`${prefix}/${rel}\0`);
                hash.update(raw);
                hash.update('\0');
            }
        };
        feedDir(resolve(frontendDir, 'src'), 'src');
        feedDir(resolve(frontendDir, '../static/i18n'), 'i18n');
        const pkg = readFileSync(resolve(frontendDir, 'package.json'), 'utf8').replace(/\r\n/g, '\n');
        hash.update(`package.json\0${pkg}\0`);
        return `csai-${hash.digest('hex').slice(0, 12)}`;
    } catch {
        return 'csai';
    }
}

const CSAI_BUILD_ID = resolveDeterministicBuildId();

export default defineConfig({
    define: {
        __CSAI_BUILD_ID__: JSON.stringify(CSAI_BUILD_ID)
    },
    plugins: [react(), {
        name: 'csai-reproducible-build-meta',
        transformIndexHtml(html) {
            return html.replace(
                '</head>',
                `  <meta name="csai-build-id" content="${CSAI_BUILD_ID}" />\n  </head>`
            );
        }
    }, {
        name: 'local-static-assets',
        configureServer(server) {
            server.middlewares.use(async (req, res, next) => {
                const path = req.url?.split('?')[0];
                if (path?.startsWith('/api/') && !process.env.CSAI_API_ORIGIN) {
                    res.writeHead(503, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: '开发服务器未连接后端，请设置 CSAI_API_ORIGIN。' }));
                    return;
                }
                if (!/^\/static\/(?:logo\.png|favicon\.ico|site\.webmanifest|i18n\/[a-z]{2}-[A-Z]{2}\.json)$/.test(path || '')) return next();
                try {
                    const data = await readFile(new URL(`..${path}`, import.meta.url));
                    res.setHeader('Content-Type', path.endsWith('.png') ? 'image/png' : path.endsWith('.ico') ? 'image/x-icon' : 'application/json');
                    res.end(data);
                } catch (error) {
                    next(error);
                }
            });
        }
    }],
    base: '/static/app/',
    build: {
        outDir: '../static/app',
        emptyOutDir: true,
        target: 'es2020',
        chunkSizeWarningLimit: 4000,
        rollupOptions: {
            output: {
                manualChunks(id) {
                    if (id.includes('node_modules/@douyinfe')) return 'semi';
                    if (id.includes('node_modules/react')) return 'react';
                    return undefined;
                }
            }
        }
    },
    server: {
        port: 5199,
        proxy: process.env.CSAI_API_ORIGIN ? {
            '/api': { target: process.env.CSAI_API_ORIGIN, changeOrigin: true }
        } : undefined
    }
});
