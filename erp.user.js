// ==UserScript==
// @name         ERP 自动脚本
// @namespace    local.erp.member-coupon
// @version      0.3.1
// @description  ERP 自动化业务增强
// @include      /^https?:\/\/(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?::\d+)?\/(?:[^/?#]+\/)*(?:desktop\.html|[^/?#]+Manager\/?)($|[?#].*)/
// @updateURL    https://raw.githubusercontent.com/zhihuibowenjizo/erp-userscript/main/erp.meta.js
// @downloadURL  https://raw.githubusercontent.com/zhihuibowenjizo/erp-userscript/main/erp.user.js
// @grant        GM_registerMenuCommand
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_addValueChangeListener
// @grant        unsafeWindow
// @run-at       document-idle
// ==/UserScript==

(() => {
    'use strict';

    const W = unsafeWindow;
    const VERSION = typeof GM_info === 'object' ? GM_info.script.version : '';
    const QUEUE = 'erp-coupon-pending-v3';
    const PREFIX_KEY = 'erp-coupon-remark-prefixes-v1';
    const DEFAULT_PREFIXES = ['累计', '当日累计'];

    // ==================== 配置 ====================

    // 站点和发券参数只保存在当前浏览器的脚本存储中。
    const SITE_KEY = 'erp-local-site-v1';
    const site = GM_getValue(SITE_KEY, null);

    function validSite(s) {
        const text = value => typeof value === 'string' && value.trim().length > 0;
        const path = value => text(value) && /^\/[a-zA-Z0-9._/-]+$/.test(value) &&
            !value.includes('..') && !value.includes('//') &&
            new URL(value, location.origin).origin === location.origin;
        const entries = Object.entries(s?.rules || {});
        return s?.schema === 1 && s.origin === location.origin &&
            path(s.desktop) && path(s.form) && s.desktop !== s.form &&
            ['logs', 'cards', 'coupons', 'orders', 'detail', 'pkg']
                .every(k => path(s.urls?.[k])) &&
            Array.isArray(s.levelOrder) && s.levelOrder.every(text) &&
            new Set(s.levelOrder).size === s.levelOrder.length &&
            entries.length > 0 && entries.every(([key, r]) =>
                /^[1-9]\d*$/.test(key) && Number.isSafeInteger(r?.id) && r.id > 0 &&
                Number.isFinite(r.amount) && r.amount > 0 && text(r.name) &&
                text(r.short) && text(r.level) && s.levelOrder.includes(r.level)) &&
            new Set(entries.map(([, r]) => r.id)).size === entries.length;
    }

    function importSite() {
        if (document.querySelector('dialog[data-erp-setup][open]')) return;
        const box = document.createElement('dialog');
        box.dataset.erpSetup = '';
        const inner = el('div');
        box.append(inner);
        const host = inner.attachShadow({ mode: 'closed' });
        const title = el('strong', '导入 ERP 本地配置');
        const note = el('p', '请选择「ERP本地配置.json」。配置保存在油猴中，后续升级无需重复导入。');
        const picker = el('input');
        picker.type = 'file';
        picker.accept = '.json,application/json';
        const status = el('p', '');
        status.setAttribute('role', 'status');
        const close = button('关闭', () => box.close());
        const reload = button('刷新 ERP', () => location.reload(), true);
        reload.hidden = true;
        const actions = el('div', undefined, 'actions');
        actions.append(close, reload);
        box.style.cssText = 'padding:0;border:1px solid #555b64;max-width:calc(100vw - 24px);margin:auto';
        host.append(el('style', CSS + `
            :host { display:block; width:min(355px, calc(100vw - 28px)); padding:15px;
                border-top:3px solid #ffb547; background:white; }
            strong { font-size:14px }
            input { width:100%; margin:8px 0 }
        `), title, note, picker, status, actions);
        box.onclose = () => box.remove();
        document.body.append(box);
        box.showModal();

        picker.onchange = async () => {
            const file = picker.files[0];
            if (!file) return;
            try {
                if (file.size > 65536) throw Error();
                const data = JSON.parse(await file.text());
                if (!validSite(data) || data.desktop !== location.pathname) throw Error();
                if (!box.open) return;
                if (!confirm('将配置绑定到 ' + location.origin +
                    '，并清除原待填批次。请先处理完正在填写的单据。继续导入？')) return;
                GM_setValue(QUEUE, null);
                GM_setValue(SITE_KEY, data);
                picker.disabled = true;
                reload.hidden = false;
                status.textContent = '已导入。请刷新 ERP 页面，重新打开发券窗口。';
            } catch {
                status.textContent = '导入失败，请检查配置格式和当前 ERP 地址。';
                picker.value = '';
            }
        };
    }

    const isHome = window === window.top &&
        location.pathname.endsWith('/desktop.html') &&
        /^(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}$/.test(location.hostname);
    const configured = validSite(site);
    if (!configured && !isHome) return;
    const { rules: RULES, urls: URLS, levelOrder } = site || {};

    // ==================== 基础工具 ====================

    const pad = n => String(n).padStart(2, '0');

    function day() {
        const t = Object.fromEntries(
            new Intl.DateTimeFormat('en-CA', {
                timeZone: 'Asia/Shanghai',
                year: 'numeric',
                month: '2-digit',
                day: '2-digit'
            }).formatToParts(new Date())
                .filter(x => x.type !== 'literal')
                .map(x => [x.type, x.value])
        );

        return `${t.year}-${t.month}-${t.day}`;
    }

    function expiry(date) {
        const [y, m, d] = date.split('-').map(Number);
        const next = new Date(Date.UTC(y, m, 1));

        const max = new Date(Date.UTC(
            next.getUTCFullYear(),
            next.getUTCMonth() + 1,
            0
        )).getUTCDate();

        return `${next.getUTCFullYear()}-${
            pad(next.getUTCMonth() + 1)
        }-${pad(Math.min(d, max))} 23:59:00`;
    }

    const enc = s => String(s)
        .split('')
        .map(c => {
            const n = c.charCodeAt(0);

            return n > 255
                ? '~u' + n.toString(16).padStart(4, '0')
                : (
                    n < 48 ||
                    (n >= 57 && n < 65) ||
                    (n > 90 && n < 97) ||
                    n > 122
                )
                    ? '~' + n.toString(16).padStart(2, '0')
                    : c;
        })
        .join('');

    function el(tag, text, className) {
        const e = document.createElement(tag);
        if (text !== undefined) e.textContent = text;
        if (className) e.className = className;
        return e;
    }

    function button(label, fn, primary = false) {
        const b = el(
            'button',
            label,
            primary ? 'primary' : ''
        );

        b.type = 'button';
        b.onclick = fn;

        return b;
    }

    function parsePrefixes(text) {
        return [...new Set(text.split(/[\r\n,，、;；]+/)
            .map(s => s.trim()).filter(Boolean))];
    }

    function readPrefixes() {
        const saved = GM_getValue(PREFIX_KEY, '');
        const list = parsePrefixes(typeof saved === 'string' ? saved : '');
        return list.length ? list : DEFAULT_PREFIXES;
    }

    // 已知等级之间的降级、平级记录不能因配置了宽泛的前缀而进入名单。
    function isUpgrade(m, prefixes) {
        const remark = String(m.rmk || '').trimStart();
        if (!prefixes.some(s => remark.startsWith(s))) return false;

        const from = levelOrder.indexOf(m.bmemlevelname);
        const to = levelOrder.indexOf(m.ememlevelname);
        return from < 0 || to < 0 || to > from;
    }

    // ==================== Excel 导出 ====================

    const Excel = (() => {
        const encoder = new TextEncoder();

        const crcTable = Array.from(
            { length: 256 },
            (_, i) => {
                let c = i;

                for (let k = 0; k < 8; k++) {
                    c = c & 1
                        ? 0xedb88320 ^ (c >>> 1)
                        : c >>> 1;
                }

                return c >>> 0;
            }
        );

        function crc32(bytes) {
            let c = 0xffffffff;

            for (const b of bytes) {
                c = crcTable[(c ^ b) & 255] ^ (c >>> 8);
            }

            return (c ^ 0xffffffff) >>> 0;
        }

        // 生成 ZIP 文件，无需第三方依赖
        function zip(files) {
            const local = [];
            const central = [];

            let offset = 0;
            let centralSize = 0;

            for (const [filename, content] of Object.entries(files)) {
                const name = encoder.encode(filename);
                const data = encoder.encode(content);
                const crc = crc32(data);

                const lh = new Uint8Array(30);
                const lv = new DataView(lh.buffer);

                lv.setUint32(0, 0x04034b50, true);
                lv.setUint16(4, 20, true);
                lv.setUint16(6, 0x0800, true);
                lv.setUint16(12, 0x21, true);
                lv.setUint32(14, crc, true);
                lv.setUint32(18, data.length, true);
                lv.setUint32(22, data.length, true);
                lv.setUint16(26, name.length, true);

                local.push(lh, name, data);

                const ch = new Uint8Array(46);
                const cv = new DataView(ch.buffer);

                cv.setUint32(0, 0x02014b50, true);
                cv.setUint16(4, 20, true);
                cv.setUint16(6, 20, true);
                cv.setUint16(8, 0x0800, true);
                cv.setUint16(14, 0x21, true);
                cv.setUint32(16, crc, true);
                cv.setUint32(20, data.length, true);
                cv.setUint32(24, data.length, true);
                cv.setUint16(28, name.length, true);
                cv.setUint32(42, offset, true);

                central.push(ch, name);

                centralSize += ch.length + name.length;
                offset += lh.length + name.length + data.length;
            }

            const end = new Uint8Array(22);
            const ev = new DataView(end.buffer);
            const count = Object.keys(files).length;

            ev.setUint32(0, 0x06054b50, true);
            ev.setUint16(8, count, true);
            ev.setUint16(10, count, true);
            ev.setUint32(12, centralSize, true);
            ev.setUint32(16, offset, true);

            return new Blob(
                [...local, ...central, end],
                {
                    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
                }
            );
        }

        function xml(value) {
            return String(value ?? '')
                .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&apos;');
        }

        function column(index) {
            let result = '';

            for (let n = index + 1; n > 0;) {
                n--;
                result =
                    String.fromCharCode(65 + n % 26) +
                    result;
                n = Math.floor(n / 26);
            }

            return result;
        }

        function exportMembers(records, date) {
            const headers = [
                '会员卡号',
                '会员名称',
                '会员手机号',
                '变更时间',
                '开始等级',
                '结束等级',
                '备注'
            ];

            const rows = [
                headers,
                ...records.map(m => [
                    m.cardno,
                    m.membername,
                    m.mobileno,
                    m.rdat,
                    m.bmemlevelname,
                    m.ememlevelname,
                    m.rmk
                ])
            ];

            const sheetRows = rows.map((row, i) => {
                const cells = row.map((value, j) => {
                    const ref = `${column(j)}${i + 1}`;

                    // 所有字段使用文本类型，保留卡号及手机号
                    return `<c r="${ref}" t="inlineStr"${
                        i === 0 ? ' s="1"' : ''
                    }><is><t xml:space="preserve">${
                        xml(value)
                    }</t></is></c>`;
                }).join('');

                return `<row r="${i + 1}">${cells}</row>`;
            }).join('');

            const ns =
                'http://schemas.openxmlformats.org/spreadsheetml/2006/main';

            const rel =
                'http://schemas.openxmlformats.org/officeDocument/2006/relationships';

            const pkg =
                'http://schemas.openxmlformats.org/package/2006/relationships';

            const decl =
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';

            const widths = [15, 16, 17, 23, 15, 15, 45];

            const cols = widths.map((w, i) =>
                `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`
            ).join('');

            const files = {
                '[Content_Types].xml':
                    decl +
                    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
                    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
                    '<Default Extension="xml" ContentType="application/xml"/>' +
                    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
                    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
                    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
                    '</Types>',

                '_rels/.rels':
                    decl +
                    `<Relationships xmlns="${pkg}">` +
                    `<Relationship Id="rId1" Type="${rel}/officeDocument" Target="xl/workbook.xml"/>` +
                    '</Relationships>',

                'xl/workbook.xml':
                    decl +
                    `<workbook xmlns="${ns}" xmlns:r="${rel}">` +
                    '<sheets>' +
                    '<sheet name="会员升级" sheetId="1" r:id="rId1"/>' +
                    '</sheets></workbook>',

                'xl/_rels/workbook.xml.rels':
                    decl +
                    `<Relationships xmlns="${pkg}">` +
                    `<Relationship Id="rId1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/>` +
                    `<Relationship Id="rId2" Type="${rel}/styles" Target="styles.xml"/>` +
                    '</Relationships>',

                'xl/styles.xml':
                    decl +
                    `<styleSheet xmlns="${ns}">` +
                    '<fonts count="2">' +
                    '<font><sz val="11"/><name val="等线"/></font>' +
                    '<font><b/><sz val="11"/><name val="等线"/></font>' +
                    '</fonts>' +
                    '<fills count="2">' +
                    '<fill><patternFill patternType="none"/></fill>' +
                    '<fill><patternFill patternType="gray125"/></fill>' +
                    '</fills>' +
                    '<borders count="1">' +
                    '<border><left/><right/><top/><bottom/><diagonal/></border>' +
                    '</borders>' +
                    '<cellStyleXfs count="1">' +
                    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>' +
                    '</cellStyleXfs>' +
                    '<cellXfs count="2">' +
                    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
                    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>' +
                    '</cellXfs>' +
                    '<cellStyles count="1">' +
                    '<cellStyle name="Normal" xfId="0" builtinId="0"/>' +
                    '</cellStyles></styleSheet>',

                'xl/worksheets/sheet1.xml':
                    decl +
                    `<worksheet xmlns="${ns}">` +
                    `<dimension ref="A1:G${rows.length}"/>` +
                    '<sheetViews><sheetView workbookViewId="0">' +
                    '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>' +
                    '</sheetView></sheetViews>' +
                    `<cols>${cols}</cols>` +
                    `<sheetData>${sheetRows}</sheetData>` +
                    `<autoFilter ref="A1:G${rows.length}"/>` +
                    '</worksheet>'
            };

            const [, month, d] = date.split('-').map(Number);

            const filename = `${month}.${d} 会员升级.xlsx`;

            const url = URL.createObjectURL(zip(files));
            const a = document.createElement('a');

            a.href = url;
            a.download = filename;

            document.body.append(a);
            a.click();
            a.remove();

            setTimeout(() => URL.revokeObjectURL(url), 30000);

            return filename;
        }

        return { exportMembers };
    })();

    // ==================== API ====================

    async function get(path, params = {}) {
        const url = new URL(path, location.origin);
        if (url.origin !== site.origin) throw Error('接口地址与当前站点不一致');

        Object.entries({
            ...params,
            _: Date.now()
        }).forEach(([k, v]) => {
            url.searchParams.set(k, String(v));
        });

        const r = await fetch(url, {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {
                'X-Requested-With': 'XMLHttpRequest'
            }
        });

        if (!r.ok) throw Error(`HTTP ${r.status}`);

        let j;

        try {
            j = await r.json();
        } catch {
            throw Error('返回异常，请检查登录状态');
        }

        if (!Array.isArray(j.list)) {
            throw Error('接口数据格式异常');
        }

        return j;
    }

    async function all(path, params = {}) {
        const rows = [];
        let total = null;

        for (let pi = 1; pi <= 100; pi++) {
            const j = await get(path, {
                pi,
                ps: 100,
                cacheable: false,
                ...params
            });

            if (!Number.isFinite(Number(j.total))) {
                throw Error('接口总数异常');
            }

            if (total === null) total = Number(j.total);

            if (Number(j.total) !== total) {
                throw Error('数据发生变化，请重新查询');
            }

            rows.push(...j.list);

            if (rows.length >= total) {
                if (rows.length !== total) {
                    throw Error('分页条数不一致');
                }

                return rows;
            }

            if (!j.list.length || j.hasNextPage === false) {
                throw Error('分页数据不完整');
            }
        }

        throw Error('超过查询上限');
    }

    function logs(date) {
        return all(URLS.logs, {
            bdate: enc(date + ' 00:00:00'),
            bdate_dataType: 12,
            edate: enc(date + ' 23:59:59'),
            edate_dataType: 12
        });
    }

    async function card(no) {
        const j = await get(URLS.cards, {
            pi: 1,
            ps: 0,
            cacheable: true,
            cardno: enc(no),
            cardno_dataType: 0,
            mobileno: '',
            mobileno_dataType: 0
        });

        const matches = j.list.filter(
            x => String(x.cardno) === String(no)
        );

        if (
            Number(j.total) !== 1 ||
            matches.length !== 1 ||
            !Number.isSafeInteger(Number(matches[0].cardid)) ||
            Number(matches[0].cardid) <= 0
        ) {
            throw Error(`会员卡 ${no} 匹配异常`);
        }

        return matches[0];
    }

    async function verifyCoupon(rule) {
        const j = await get(URLS.coupons, {
            pi: 1,
            ps: 0,
            cacheable: true
        });

        if (!j.list.some(x =>
            Number(x.coupid) === rule.id &&
            x.coupname === rule.name
        )) {
            throw Error('优惠券定义不匹配');
        }
    }

    // ==================== 查重 ====================

    async function existing(date, groups) {
        const seen = new Map();

        const wanted = new Set(
            groups.flatMap(g =>
                g.members.map(m =>
                    `${m.cardno}:${RULES[g.level].id}`
                )
            )
        );

        if (!wanted.size) return seen;

        const orders = await all(URLS.orders);

        for (const o of orders) {
            if (!o.sendid || !o.rdat) {
                throw Error('单据数据不完整');
            }

            if (String(o.rdat).slice(0, 10) < date) {
                continue;
            }

            const p = {
                cacheable: false,
                sendid: enc(o.sendid),
                sendid_dataType: 1
            };

            const pk = await get(URLS.pkg, p);

            if (Number(pk.total) !== pk.list.length) {
                throw Error('券包明细不完整');
            }

            const relevant = pk.list.filter(x =>
                Object.values(RULES).some(
                    r => r.id === Number(x.coupid)
                )
            );

            if (!relevant.length) continue;

            const d = await get(URLS.detail, p);

            if (Number(d.total) !== d.list.length) {
                throw Error('会员明细不完整');
            }

            for (const m of d.list) {
                for (const k of relevant) {
                    const key = `${m.cardno}:${k.coupid}`;

                    if (wanted.has(key)) {
                        seen.set(
                            key,
                            o.sendcode || '已有单据'
                        );
                    }
                }
            }
        }

        return seen;
    }

    // ==================== 界面样式 ====================

    const CSS = `
        :host {
            font: 12px/1.5 "Microsoft YaHei",
                system-ui, sans-serif;
            color: #25282e;
            text-align: left;
            color-scheme: light;
        }

        *, *::before, *::after {
            box-sizing: border-box;
            border-radius: 0 !important;
        }

        button, input, textarea {
            font: inherit;
        }

        button {
            border: 1px solid #b9bdc4;
            background: #fff;
            color: #353941;
            padding: 5px 9px;
            cursor: pointer;
            white-space: nowrap;
        }

        button:hover:not(:disabled) {
            background: #f2f3f5;
            border-color: #777d86;
        }

        button.primary {
            background: #ffb547;
            border-color: #d89a38;
            color: #30220c;
            font-weight: 600;
        }

        button.primary:hover:not(:disabled) {
            background: #efa32d;
        }

        button.export {
            background: #217346;
            border-color: #217346;
            color: #fff;
        }

        button.export:hover:not(:disabled) {
            background: #185b36;
            border-color: #185b36;
        }

        button:disabled {
            opacity: .4;
            cursor: not-allowed;
        }

        button:focus-visible,
        input:focus-visible,
        textarea:focus-visible {
            outline: 2px solid #e8a13d;
            outline-offset: 1px;
        }

        .entry {
            position: fixed;
            pointer-events: auto;
            background: #24272d;
            color: #fff;
            border: 1px solid #555b64;
            border-left: 3px solid #ffb547;
            padding: 6px 10px;
            font-weight: 600;
            cursor: grab;
            touch-action: none;
            user-select: none;
            box-shadow: 0 2px 5px #0002;
        }

        .entry::before {
            content: '⠿';
            color: #ffb547;
            margin-right: 7px;
        }

        .entry:hover:not(:disabled) {
            background: #363a42;
            color: #fff;
            border-left-color: #ffb547;
        }

        .entry.anchored {
            cursor: pointer;
            padding: 3px 7px;
        }

        .entry.anchored::before {
            content: '+';
        }

        .entry.dragging {
            cursor: grabbing;
        }

        .shell {
            position: fixed;
            pointer-events: auto;
            width: min(365px, calc(100vw - 16px));
            max-height: calc(100vh - 16px);
            display: flex;
            flex-direction: column;
            background: #fff;
            border: 1px solid #555b64;
            box-shadow: 0 4px 14px #0003;
            overflow: hidden;
        }

        .shell.dialog {
            width: min(285px, calc(100vw - 16px));
        }

        header {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 6px 9px;
            background: #24272d;
            color: #fff;
            flex-shrink: 0;
            border-top: 2px solid #ffb547;
        }

        .logo {
            color: #ffb547;
            font: bold 15px monospace;
        }

        .heading {
            flex: 1;
            font-size: 13px;
            font-weight: 600;
        }

        .version {
            font: 10px monospace;
            color: #a4a8ae;
        }

        .close {
            padding: 0 5px;
            font-size: 16px;
            line-height: 20px;
            border: 0;
            background: transparent;
            color: #d8d9dc;
        }

        .close:hover:not(:disabled) {
            background: #454952;
            color: #fff;
        }

        .modules {
            display: flex;
            gap: 0;
            background: #30343b;
            overflow-x: auto;
            flex-shrink: 0;
        }

        .module-tab {
            background: transparent;
            border: 0;
            border-right: 1px solid #4b5059;
            padding: 5px 12px;
            color: #b5b8bf;
        }

        .module-tab.active {
            background: #fff;
            color: #9b610b;
            font-weight: 600;
            box-shadow: inset 0 2px #ffb547;
        }

        .module-tab:last-child:not(:first-child) {
            margin-left: auto;
            border-right: 0;
        }

        .module-tab:hover:not(:disabled) {
            color: #754708;
        }

        textarea {
            display: block;
            width: 100%;
            resize: vertical;
            min-height: 60px;
            margin: 6px 0;
            padding: 5px 7px;
            border: 1px solid #b9bdc4;
            color: #25282e;
        }

        .content {
            padding: 8px 10px;
            overflow: auto;
            min-height: 0;
            scrollbar-width: thin;
        }

        .module-view {
            min-width: 0;
        }

        .row {
            display: flex;
            align-items: center;
            gap: 6px;
            justify-content: space-between;
            flex-wrap: wrap;
        }

        input[type=date] {
            min-width: 105px;
            flex: 1;
            border: 1px solid #b9bdc4;
            padding: 4px 6px;
            color: #25282e;
            background: #fff;
        }

        input[type=checkbox] {
            accent-color: #b77a22;
            flex-shrink: 0;
            margin: 0;
        }

        p {
            margin: 5px 0;
            overflow-wrap: anywhere;
        }

        .status {
            font-size: 11px;
            color: #555b64;
            padding: 3px 0;
        }

        .status.error {
            color: #b42318;
        }

        .stats {
            display: flex;
            align-items: center;
            gap: 12px;
            margin: 7px 0;
            font-size: 11px;
            color: #555b64;
        }

        .stats .pending {
            color: #9b610b;
            font-weight: 600;
        }

        .group {
            border-top: 1px solid #cdd0d5;
            padding: 6px 0;
        }

        .group:last-child {
            padding-bottom: 0;
        }

        .group-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 3px;
            font-weight: 600;
        }

        .amount {
            font-family: Consolas, monospace;
        }

        .member {
            display: flex;
            align-items: center;
            gap: 5px;
            padding: 4px 0;
            border-bottom: 1px solid #eceef0;
            font-size: 11px;
        }

        .member:last-of-type {
            border-bottom: 0;
        }

        .member:hover {
            background: #fff8e9;
        }

        .member-info {
            display: flex;
            flex-direction: column;
            gap: 0;
            flex: 1;
            min-width: 0;
            overflow-wrap: anywhere;
        }

        .member-sub {
            font-size: 10px;
            color: #777d86;
        }

        .member.done {
            color: #92969d;
        }

        .member-state {
            flex-shrink: 0;
            font-size: 10px;
            color: #777d86;
        }

        .empty {
            color: #777d86;
            font-size: 11px;
        }

        .actions {
            display: flex;
            justify-content: flex-end;
            gap: 6px;
            margin-top: 6px;
        }

        [hidden] {
            display: none !important;
        }
    `;

    // ==================== 窗口与模块 ====================

    function panel(isDialog = false) {
        const key = 'erp-script-position-' +
            (isDialog ? 'dialog' : 'desktop');

        const host = el('div');

        host.style.cssText = `
            position: fixed;
            inset: 0;
            z-index: 2147483647;
            pointer-events: none;
        `;

        document.body.append(host);

        const root = host.attachShadow({ mode: 'open' });
        root.append(el('style', CSS));

        const toggle = el(
            'button',
            isDialog ? '填入发券单' : 'ERP 自动脚本',
            'entry'
        );

        toggle.type = 'button';
        toggle.title = '点击展开，按住拖动';

        const shell = el(
            'section',
            undefined,
            isDialog ? 'shell dialog' : 'shell'
        );

        shell.hidden = true;

        const header = el('header');
        const logo = el('span', '>_', 'logo');
        const heading = el('span', 'ERP 自动脚本', 'heading');
        const version = el('span', VERSION, 'version');
        const close = button('−', () => setOpen(false));

        close.className = 'close';
        close.title = '收起';

        header.append(logo, heading, version, close);

        const nav = el('nav', undefined, 'modules');
        const content = el('div', undefined, 'content');

        shell.append(header, nav, content);
        root.append(toggle, shell);

        const modules = new Map();

        function activateModule(id) {
            for (const [k, m] of modules) {
                m.view.hidden = k !== id;
                m.tab.classList.toggle('active', k === id);
            }

            requestAnimationFrame(placePanel);
        }

        function registerModule(id, label) {
            if (modules.has(id)) {
                return modules.get(id).view;
            }

            const tab = button(label, () => activateModule(id));
            tab.className = 'module-tab';

            const view = el('div', undefined, 'module-view');
            view.hidden = true;

            modules.set(id, { tab, view });

            nav.append(tab);
            content.append(view);

            if (modules.size === 1) activateModule(id);

            return view;
        }

        const saved = GM_getValue(key, null);
        const margin = 8;

        let x = Number.isFinite(saved?.x) ? saved.x : 20;
        let y = Number.isFinite(saved?.y)
            ? saved.y
            : innerHeight - 85;

        let anchored = false;

        const clamp = (n, min, max) =>
            Math.max(min, Math.min(Math.max(min, max), n));

        const input = () => isDialog
            ? document.getElementById('edtSendCode')
            : null;

        function placeToggle() {
            const r = input()?.getBoundingClientRect();

            anchored = !!(
                r && r.width && r.height &&
                r.top < innerHeight &&
                r.bottom > 0 &&
                r.right > 0 &&
                r.left < innerWidth
            );

            toggle.classList.toggle('anchored', anchored);

            let left = x;
            let top = y;

            if (anchored) {
                left = r.right + 7;
                top = r.top +
                    (r.height - toggle.offsetHeight) / 2;

                if (left + toggle.offsetWidth > innerWidth - margin) {
                    left = r.left;
                    top = r.bottom + 4;
                }
            } else {
                x = clamp(
                    x, margin,
                    innerWidth - toggle.offsetWidth - margin
                );

                y = clamp(
                    y, margin,
                    innerHeight - toggle.offsetHeight - margin
                );

                left = x;
                top = y;
            }

            toggle.style.left = clamp(
                left, margin,
                innerWidth - toggle.offsetWidth - margin
            ) + 'px';

            toggle.style.top = clamp(
                top, margin,
                innerHeight - toggle.offsetHeight - margin
            ) + 'px';
        }

        function placePanel() {
            if (shell.hidden) return;

            const r = toggle.getBoundingClientRect();
            const w = shell.offsetWidth;
            const h = shell.offsetHeight;

            let left = isDialog && anchored
                ? r.right - w
                : r.left;

            let top = r.bottom + 5;

            if (
                top + h > innerHeight - margin &&
                r.top - h - 5 >= margin
            ) {
                top = r.top - h - 5;
            }

            shell.style.left = clamp(
                left, margin, innerWidth - w - margin
            ) + 'px';

            shell.style.top = clamp(
                top, margin, innerHeight - h - margin
            ) + 'px';
        }

        function setOpen(open) {
            shell.hidden = !open;

            toggle.setAttribute(
                'aria-expanded',
                String(open)
            );

            if (open) {
                placeToggle();
                placePanel();
            }
        }

        let drag = null;
        let moved = false;

        toggle.addEventListener('pointerdown', e => {
            if (anchored || e.button !== 0 || !e.isPrimary) return;

            moved = false;

            drag = {
                id: e.pointerId,
                sx: e.clientX,
                sy: e.clientY,
                x,
                y
            };

            toggle.setPointerCapture(e.pointerId);
        });

        toggle.addEventListener('pointermove', e => {
            if (!drag || drag.id !== e.pointerId) return;

            const dx = e.clientX - drag.sx;
            const dy = e.clientY - drag.sy;

            if (!moved && Math.hypot(dx, dy) < 5) return;

            moved = true;

            toggle.classList.add('dragging');
            setOpen(false);

            x = drag.x + dx;
            y = drag.y + dy;

            placeToggle();
        });

        function endDrag(e) {
            if (!drag || drag.id !== e.pointerId) return;

            if (moved) GM_setValue(key, { x, y });

            if (toggle.hasPointerCapture(e.pointerId)) {
                toggle.releasePointerCapture(e.pointerId);
            }

            drag = null;
            toggle.classList.remove('dragging');
        }

        toggle.addEventListener('pointerup', endDrag);
        toggle.addEventListener('pointercancel', endDrag);

        toggle.addEventListener('lostpointercapture', () => {
            drag = null;
            toggle.classList.remove('dragging');
        });

        toggle.onclick = e => {
            if (moved && e.detail !== 0) {
                moved = false;
                return;
            }

            moved = false;
            setOpen(shell.hidden);
        };

        root.addEventListener('keydown', e => {
            if (e.key === 'Escape' && !shell.hidden) {
                e.stopPropagation();
                setOpen(false);
            }
        });

        function reposition() {
            placeToggle();
            placePanel();
        }

        window.addEventListener('resize', reposition);
        window.addEventListener('scroll', reposition, true);

        if (typeof ResizeObserver !== 'undefined') {
            const ro = new ResizeObserver(reposition);

            ro.observe(toggle);
            ro.observe(shell);

            if (input()) ro.observe(input());
        }

        placeToggle();

        return {
            toggle,
            registerModule,
            activateModule,
            open: () => setOpen(true),
            close: () => setOpen(false)
        };
    }

    // ==================== 会员发券模块 ====================

    function desktop() {
        const app = panel();

        const box = app.registerModule(
            'member-coupon',
            '会员发券'
        );

        const row = el('div', undefined, 'row');

        const date = el('input');
        date.type = 'date';
        date.value = day();
        date.max = day();

        const status = el('p', '', 'status');
        status.hidden = true;

        const stats = el('div', undefined, 'stats');
        stats.hidden = true;

        const results = el('div');

        let busy = false;

        // 保存本次查询的全部升级记录
        let revision = 0;
        let exportRows = [];
        let exportDate = '';

        function message(text, error = false) {
            status.hidden = !text;
            status.textContent = text;
            status.classList.toggle('error', error);
        }

        // 导出不受发券查重、勾选状态影响
        const exportBtn = button('导出 Excel', () => {
            if (busy || !exportRows.length) return;

            try {
                if (date.value !== exportDate) {
                    throw Error('日期已变更，请重新查询');
                }

                Excel.exportMembers(
                    exportRows,
                    exportDate
                );

                message(`已导出 ${exportRows.length} 条`);
            } catch (e) {
                message('导出失败：' + e.message, true);
            }
        });

        exportBtn.className = 'export';
        exportBtn.disabled = true;

        function setBusy(v) {
            busy = v;
            scan.disabled = v;
            date.disabled = v;
            saveConfig.disabled = v;
            exportBtn.disabled = v || !exportRows.length;
        }

        function resetResults() {
            revision++;
            results.replaceChildren();
            stats.hidden = true;

            exportRows = [];
            exportDate = '';
            exportBtn.disabled = true;

            message('');
        }

        function resetDate() {
            resetResults();
            const q = pending();
            if (q && q.date !== date.value) GM_setValue(QUEUE, null);
        }

        date.oninput = date.onchange = resetDate;

        const scan = button('查询会员', async () => {
            if (busy) return;

            resetDate();
            const version = revision;
            const chosenDate = date.value;
            const prefixes = readPrefixes();
            const isCurrent = () => version === revision && chosenDate === date.value;
            setBusy(true);

            try {
                if (!chosenDate || chosenDate > day()) {
                    throw Error('日期无效');
                }

                message('查询中…');

                const records = await logs(chosenDate);
                if (!isCurrent()) return;

                // 统计、导出和分组使用同一份名单，发券再做等级校验和查重。
                exportRows = records.filter(m =>
                    String(m.rdat || '').startsWith(chosenDate) &&
                    isUpgrade(m, prefixes)
                );

                exportDate = chosenDate;

                const groups = Object.entries(RULES).map(
                    ([level, rule]) => ({
                        level: Number(level),
                        rule,
                        members: []
                    })
                );

                const seen = new Set();
                let unsupported = 0;

                for (const m of exportRows) {
                    const g = groups.find(x =>
                        x.level === Number(m.memlevel) &&
                        x.rule.level === m.ememlevelname
                    );

                    if (!g || !m.cardno) {
                        unsupported++;
                        continue;
                    }

                    const k = `${m.cardno}:${g.rule.id}`;

                    if (seen.has(k)) continue;

                    seen.add(k);
                    g.members.push(m);
                }

                const dup = await existing(chosenDate, groups);
                if (!isCurrent()) return;

                stats.replaceChildren(
                    el('span', `变动 ${records.length}`),
                    el('span', `升级 ${exportRows.length}`),
                    el(
                        'span',
                        `待处理 ${seen.size - dup.size}`,
                        'pending'
                    )
                );

                stats.hidden = false;

                message(
                    unsupported ? `等级或卡号异常，跳过发券 ${unsupported} 条` : ''
                );

                for (const g of groups) {
                    const block = el('div', undefined, 'group');
                    const head = el('div', undefined, 'group-head');

                    head.append(
                        el('span', g.rule.level),
                        el('span', `¥${g.rule.amount}`, 'amount')
                    );

                    block.append(head);

                    const checks = [];

                    for (const m of g.members) {
                        const old = dup.get(
                            `${m.cardno}:${g.rule.id}`
                        );

                        const label = el(
                            'label',
                            undefined,
                            old ? 'member done' : 'member'
                        );

                        const c = el('input');

                        c.type = 'checkbox';
                        c.disabled = !!old;
                        c.checked = !old;

                        const info = el(
                            'div',
                            undefined,
                            'member-info'
                        );

                        info.append(
                            el(
                                'span',
                                `${m.membername || '会员'} · ${m.cardno}`
                            ),
                            el(
                                'span',
                                `${m.bmemlevelname} → ${m.ememlevelname}`,
                                'member-sub'
                            )
                        );

                        label.append(c, info);

                        if (old) {
                            const state = el(
                                'span',
                                '已有单据',
                                'member-state'
                            );

                            state.title = old;
                            label.append(state);
                        }

                        block.append(label);
                        checks.push({ m, c });
                    }

                    if (!checks.length) {
                        block.append(
                            el('p', '暂无升级', 'empty')
                        );
                    }

                    if (checks.some(x => !x.c.disabled)) {
                        const actions = el(
                            'div', undefined, 'actions'
                        );

                        const prepare = button(
                            '准备发券单',
                            async () => {
                                if (busy || !isCurrent()) return;

                                const selected = checks
                                    .filter(x =>
                                        x.c.checked && !x.c.disabled
                                    )
                                    .map(x => x.m);

                                if (!selected.length) return;

                                setBusy(true);
                                prepare.disabled = true;

                                try {
                                    const current = pending();
                                    if (current) {
                                        if (!confirm(`替换待填单据？\n${summary(current)}`)) return;
                                        assertCurrent(current);
                                        // 一旦确认替换，即使后续核对失败也不能再填旧批次。
                                        GM_setValue(QUEUE, null);
                                    }

                                    message('核对会员…');

                                    await verifyCoupon(g.rule);

                                    const fresh = await existing(
                                        chosenDate,
                                        [{
                                            ...g,
                                            members: selected
                                        }]
                                    );

                                    if (fresh.size) {
                                        throw Error('存在重复单据，请重新查询');
                                    }

                                    const members = [];

                                    for (const m of selected) {
                                        const c = await card(m.cardno);

                                        members.push({
                                            cardid: Number(c.cardid),
                                            cardno: String(c.cardno)
                                        });
                                    }

                                    if (!isCurrent()) return;
                                    if (pending()) {
                                        throw Error('其他窗口已准备新单据，请核对后重试');
                                    }
                                    GM_setValue(QUEUE, {
                                        id: crypto.getRandomValues(new Uint32Array(4)).join('-'),
                                        date: chosenDate,
                                        level: g.level,
                                        members,
                                        expires: Date.now() + 900000
                                    });

                                    message(
                                        `已准备 ${chosenDate} · ${g.rule.level} · ${members.length} 人，请新增发券单`
                                    );

                                    app.close();

                                } catch (e) {
                                    if (isCurrent()) message(e.message, true);
                                } finally {
                                    setBusy(false);
                                    updateCount();
                                }
                            },
                            true
                        );

                        function updateCount() {
                            const count = checks.filter(
                                x => x.c.checked && !x.c.disabled
                            ).length;

                            prepare.textContent = `准备发券单 (${count})`;
                            prepare.disabled = !count || busy;
                        }

                        checks.forEach(({ c }) => {
                            c.addEventListener('change', updateCount);
                        });

                        actions.append(prepare);
                        block.append(actions);

                        queueMicrotask(updateCount);
                    }

                    results.append(block);
                }

            } catch (e) {
                if (isCurrent()) message(e.message, true);
            } finally {
                setBusy(false);
            }
        }, true);

        row.append(date, scan, exportBtn);
        box.append(row, status, stats, results);

        const config = app.registerModule('config', '配置');
        const label = el('label', '升级备注开头');
        const editor = el('textarea');
        editor.rows = 4;
        editor.value = readPrefixes().join('\n');
        editor.spellcheck = false;
        label.append(editor);

        const hint = el('p', '每行一个，也可用逗号或顿号分隔。备注以任意一项开头即匹配。', 'status');
        const note = el('p', '修改后需重新查询，原待填单据将失效。', 'status');
        const actions = el('div', undefined, 'actions');
        const defaults = button('恢复默认', () => {
            editor.value = DEFAULT_PREFIXES.join('\n');
            editor.setCustomValidity('');
            editor.focus();
        });
        const saveConfig = button('保存配置', () => {
            if (busy) return;
            const list = parsePrefixes(editor.value);
            if (!list.length) {
                editor.focus();
                editor.setCustomValidity('请至少填写一个备注开头');
                editor.reportValidity();
                return;
            }
            editor.value = list.join('\n');
            if (editor.value !== readPrefixes().join('\n')) {
                GM_setValue(PREFIX_KEY, editor.value);
                GM_setValue(QUEUE, null);
                resetResults();
                message('配置已保存，请重新查询会员');
            }
            app.activateModule('member-coupon');
        }, true);
        editor.oninput = () => editor.setCustomValidity('');
        actions.append(defaults, saveConfig);
        config.append(label, hint, note, actions);

        if (typeof GM_addValueChangeListener === 'function') {
            GM_addValueChangeListener(PREFIX_KEY, (_, old, value, remote) => {
                if (!remote) return;
                editor.value = readPrefixes().join('\n');
                resetResults();
                message('匹配配置已更新，请重新查询会员');
            });
        }
    }

    // ==================== ERP 表单 ====================

    function rows(ds) {
        const out = [];
        let r = ds.getFirstRecord();

        while (r) {
            out.push(r);

            if (out.length > 10000) {
                throw Error('表单记录异常');
            }

            r = r.getNextRecord();
        }

        return out;
    }

    function append(ds, data) {
        const before = rows(ds).length;

        ds.appendRecord(data);

        const rr = rows(ds);

        if (rr.length !== before + 1) {
            throw Error('添加记录失败');
        }

        return rr[rr.length - 1];
    }

    const formReady = () =>
        W.actionCode === 'AC_NEW' &&
        W.dsSend &&
        W.dsSendDetail &&
        W.dsMemlevel &&
        W.dsSendCouponPkg &&
        typeof W.saveData === 'function';

    function assertNew() {
        if (
            !formReady() ||
            String(W.dsSend.getValue('sta')) !== '1' ||
            !W.dsSend.getValue('sendid') ||
            Number(W.dsSend.getValue('impflag') || 0) !== 0
        ) {
            throw Error('仅支持新增录入单据');
        }
    }

    function pending() {
        const q = GM_getValue(QUEUE, null);

        if (
            !q?.id ||
            !Number.isFinite(q.expires) ||
            q.expires <= Date.now() ||
            !RULES[q.level] ||
            !Array.isArray(q.members) ||
            !q.members.length
        ) return null;

        return q;
    }

    function summary(q) {
        return `${q.date} · ${RULES[q.level].level} · ${q.members.length} 人`;
    }

    function assertCurrent(q) {
        if (pending()?.id !== q.id) {
            throw Error('待填单据已更换或失效，请重新核对');
        }
    }

    function formEmpty() {
        return !W.dsSendDetail.getFirstRecord() &&
            !W.dsMemlevel.getFirstRecord() &&
            !W.dsSendCouponPkg.getFirstRecord() &&
            !W.dsSend.getValue('rmk');
    }

    function assertEmpty() {
        if (!formEmpty()) throw Error('表单非空，请重新新增');
    }

    function assertBatch(q, id) {
        assertCurrent(q);
        assertNew();
        if (String(W.dsSend.getValue('sendid')) !== String(id)) {
            throw Error('ERP 单据已切换，请重新填入');
        }
    }

    // ==================== 表单校验 ====================

    function verifyForm({ q, id, until, remark }) {
        assertBatch(q, id);

        const rule = RULES[q.level];

        if (rows(W.dsMemlevel).length) {
            throw Error('指定会员等级必须为空');
        }

        const mm = rows(W.dsSendDetail);

        if (
            mm.length !== q.members.length ||
            new Set(
                mm.map(r => String(r.getValue('cardid')))
            ).size !== mm.length ||
            !q.members.every(m =>
                mm.some(r =>
                    String(r.getValue('cardid')) === String(m.cardid) &&
                    String(r.getValue('cardno')) === m.cardno
                )
            )
        ) {
            throw Error('会员明细不一致');
        }

        const p = rows(W.dsSendCouponPkg);

        if (
            p.length !== 1 ||
            Number(p[0].getValue('coupid')) !== rule.id ||
            Number(p[0].getValue('coupamt')) !== rule.amount ||
            Number(p[0].getValue('qty')) !== 1 ||
            String(p[0].getValue('coupname')) !== rule.name
        ) {
            throw Error('券包明细不一致');
        }

        let v = p[0].getValue('lastdate');

        if (Object.prototype.toString.call(v) === '[object Date]') {
            v = `${v.getFullYear()}-${pad(v.getMonth() + 1)}-` +
                `${pad(v.getDate())} ${pad(v.getHours())}:` +
                `${pad(v.getMinutes())}:${pad(v.getSeconds())}`;
        }

        if (String(v) !== until) {
            throw Error('截止日期不一致');
        }

        if (
            String(W.dsSend.getValue('rmk')) !== remark ||
            !W.edtSendCode?.value
        ) {
            throw Error('备注或编号不一致');
        }
    }

    // ==================== 单据填写 ====================

    function dialog() {
        const app = panel(true);

        const box = app.registerModule(
            'coupon-form',
            '单据填写'
        );

        const status = el('p', '', 'status');

        let prepared = null;
        let busy = false;

        function message(text, error = false) {
            status.textContent = text;
            status.hidden = !text;
            status.classList.toggle('error', error);
        }

        function checkDuplicate(q) {
            return existing(q.date, [{
                level: q.level,
                members: q.members
            }]);
        }

        const save = button('保存单据', async () => {
            if (busy || !prepared) return;

            busy = true;
            fill.disabled = true;
            save.disabled = true;

            try {
                const { q } = prepared;

                verifyForm(prepared);

                const duplicates = await checkDuplicate(q);

                if (duplicates.size) {
                    throw Error('存在重复单据，请核对');
                }

                verifyForm(prepared);

                if (!confirm(
                    `保存 ${summary(q)}，` +
                    `每人一张 ¥${RULES[q.level].amount} 券？`
                )) {
                    save.disabled = false;
                    return;
                }

                verifyForm(prepared);
                GM_setValue(QUEUE, null);
                prepared = null;

                message('已提交保存，请核对 ERP 结果');

                // 仅保存，不执行审核
                W.saveData();

            } catch (e) {
                message(e.message, true);
            } finally {
                busy = false;
                fill.disabled = !!prepared || !pending();
            }
        }, true);

        save.disabled = true;

        const fill = button('填入本组', async () => {
            if (busy) return;

            busy = true;
            fill.disabled = true;
            save.disabled = true;
            prepared = null;

            try {
                assertNew();

                const q = pending();
                if (!q) throw Error('请先准备发券单');
                const rule = RULES[q.level];
                const id = W.dsSend.getValue('sendid');

                assertEmpty();

                if (!W.edtSendCode?.value) {
                    document
                        .getElementById('edtSendCode')
                        ?.focus();

                    throw Error('请按 Enter 生成单据编号');
                }

                message(`填写中… ${summary(q)}`);

                await verifyCoupon(rule);

                if ((await checkDuplicate(q)).size) {
                    throw Error('存在重复单据');
                }

                const members = [];

                for (const m of q.members) {
                    const c = await card(m.cardno);

                    if (Number(c.cardid) !== m.cardid) {
                        throw Error('会员身份变化');
                    }

                    members.push(c);
                }

                assertBatch(q, id);
                assertEmpty();

                const until = expiry(day());

                const remark =
                    `${Number(q.date.slice(5, 7))}.` +
                    `${Number(q.date.slice(8, 10))}` +
                    `升级${rule.short}`;

                W.dsSend.setValue('rmk', remark);

                members.forEach((m, i) => {
                    append(W.dsSendDetail, {
                        sendid: id,
                        sno: i + 1,
                        cardid: Number(m.cardid),
                        cardno: String(m.cardno),
                        membername: m.membername,
                        mobileno: m.mobileno,
                        plateno: m.plateno
                    });
                });

                append(W.dsSendCouponPkg, {
                    sendid: id,
                    sno: 1,
                    coupid: rule.id,
                    coupname: rule.name,
                    coupamt: rule.amount,
                    lastdate: until,
                    qty: 1
                });

                prepared = { q, id, until, remark };
                verifyForm(prepared);

                save.disabled = false;

                message(
                    `已填写 ${summary(q)} · ¥${rule.amount}/人`
                );

            } catch (e) {
                prepared = null;

                message(
                    e.message + '；如已部分填写，请取消单据',
                    true
                );
            } finally {
                busy = false;
                fill.disabled = !!prepared || !pending();
            }
        }, true);

        const actions = el('div', undefined, 'actions');

        actions.append(fill, save);
        box.append(status, actions);

        // ERP 可能复用已打开的窗口。只更新脚本状态，不覆盖用户已填的表单。
        function refresh() {
            if (busy) return;
            const q = pending();
            if (prepared && formReady() && formEmpty()) prepared = null;

            if (prepared) {
                const valid = q?.id === prepared.q.id && formReady() &&
                    String(W.dsSend.getValue('sendid')) === String(prepared.id);
                save.disabled = !valid;
                fill.disabled = true;
                if (valid) message(`已填写 ${summary(q)}`);
                else message(`原单据（${summary(prepared.q)}）已失效，请取消旧单后重新新增`, true);
                return;
            }

            save.disabled = true;
            fill.disabled = !q;
            message(q ? summary(q) : '暂无待填单据，请先准备发券单');
        }

        refresh();
        if (typeof GM_addValueChangeListener === 'function') {
            GM_addValueChangeListener(QUEUE, refresh);
        }

        app.toggle.addEventListener('click', e => {
            refresh();
            if (
                app.toggle.classList.contains('anchored') &&
                !W.edtSendCode?.value
            ) {
                e.stopImmediatePropagation();

                app.open();

                document
                    .getElementById('edtSendCode')
                    ?.focus();

                message('按 Enter 生成编号');
            }
        }, true);
    }

    // ==================== 应用入口 ====================

    // 必须等 CSS 初始化完毕后再创建入口。首次运行仅允许导入，不发业务请求。
    if (isHome) {
        if (typeof GM_registerMenuCommand === 'function') {
            GM_registerMenuCommand('导入 ERP 本地配置', importSite);
        }
        if (!configured || location.pathname !== site.desktop) {
            const host = el('div');
            host.style.cssText = 'position:fixed;left:20px;bottom:52px;z-index:2147483647';
            const root = host.attachShadow({ mode: 'open' });
            const setup = button('ERP 自动脚本 · 导入配置', importSite);
            setup.className = 'entry setup';
            setup.title = '选择 ERP本地配置.json 启用会员发券';
            root.append(el('style', CSS + `
                .entry.setup { position:static; cursor:pointer; }
                .entry.setup::before { content:'+'; }
            `), setup);
            document.documentElement.append(host);
            return;
        }
    }

    if (
        location.pathname === site.desktop &&
        window === window.top
    ) {
        desktop();

    } else if (
        location.pathname.replace(/\/$/, '') ===
        site.form
    ) {
        let attempts = 0;

        const timer = setInterval(() => {
            if (formReady()) {
                clearInterval(timer);
                dialog();
            } else if (++attempts >= 120) {
                clearInterval(timer);
            }
        }, 500);
    }

})();
