// UCC external control. The password stays in the account form until Splunk saves it.
export default class TestConnection {
    constructor(config, el, data, setValue, util) {
        this.el = el;
        this.util = util;
        this.mode = data.mode;
    }

    render() {
        const control = (label, probe) => {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn';
            button.textContent = label;
            button.onclick = () => run(button, label, probe);
            return button;
        };
        const statusButton = control('Test connection', 'status');
        const devicesButton = control('Test devices', 'devices');
        const result = document.createElement('div');
        result.setAttribute('role', 'status');
        result.style.marginTop = '6px';
        this.el.replaceChildren(statusButton, ' ', devicesButton, result);

        let generation = 0;
        const run = async (button, label, probe) => {
            const request = ++generation;
            statusButton.disabled = devicesButton.disabled = true;
            button.textContent = 'Testing…';
            result.textContent = '';
            try {
                const params = await this.parameters(probe);
                if (params.allow_http === '1' && !window.confirm('Send the API token over unencrypted HTTP to this NetBox server?')) {
                    return;
                }
                const status = await this.probe({...params, probe});
                if (request !== generation) return;
                const code = Number(status.http_status);
                const message = Array.isArray(status.message) ? status.message[0] : status.message;
                result.textContent = (code ? 'HTTP ' + code + ' · ' : '') + message;
            } catch (error) {
                if (request === generation) result.textContent = error.message;
            } finally {
                statusButton.disabled = devicesButton.disabled = false;
                button.textContent = label;
            }
        };
        // A result is valid only for the values that were tested.
        this.el.closest('[role="dialog"]')?.addEventListener('input', () => {
            generation++;
            result.textContent = '';
        });
        return this;
    }

    parameters(probe) {
        // UCC exposes current unsaved values through the custom control's state updater.
        return new Promise((resolve, reject) => {
            this.util.setState(state => {
                const fields = state.data;
                const url = (fields.netbox_url.value || '').trim();
                const token = (fields.api_token.value || '').trim();
                const account = fields.name.value;
                const http = /^http:\/\//i.test(url);
                const permitted = /^(true|1|yes|on)$/i.test(String(fields.allow_http.value));
                const stored = this.mode === 'edit' && account && (!token || /^\*+$/.test(token));
                if (http && !permitted) {
                    if (probe === 'devices') reject(new Error('Enable Allow HTTP to test device access over HTTP.'));
                    else resolve({netbox_url: url});
                } else if (stored) {
                    // The collector resolves both values. A saved token never follows a form URL.
                    resolve({account});
                } else if (!http && !/^https:\/\//i.test(url)) {
                    reject(new Error('Use HTTPS for the token test. Enter the NetBox base URL without /api/status/.'));
                } else if (!token || /^\*+$/.test(token)) {
                    reject(new Error('Enter a read-only API token to test this connection.'));
                } else {
                    resolve({netbox_url: url, password: token, allow_http: http && permitted ? '1' : '0'});
                }
                return state;
            });
        });
    }

    async probe(params) {
        const config = window.$C || {};
        const cookieName = 'splunkweb_csrf_token_' + config.MRSPARKLE_PORT_NUMBER + '=';
        const cookie = document.cookie.split('; ').find(item => item.startsWith(cookieName));
        const key = cookie ? decodeURIComponent(cookie.slice(cookieName.length)) : config.FORM_KEY;
        if (!key) throw new Error('Splunk Web session expired. Reload this page.');

        const raw = config.SPLUNKD_RAW_PATH || config.SPLUNKD_PATH || '/splunkd/__raw';
        const url = new URL(raw.replace(/\/$/, '') + '/servicesNS/nobody/TA-netbox/TA-netbox_test', location.origin);
        if (url.origin !== location.origin) throw new Error('Invalid Splunk Web service URL.');
        url.searchParams.set('output_mode', 'json');
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 15000);
        try {
            const response = await fetch(url, {
                method: 'POST',
                credentials: 'same-origin',
                redirect: 'error',
                signal: controller.signal,
                headers: {'X-Splunk-Form-Key': key, 'X-Requested-With': 'XMLHttpRequest'},
                body: new URLSearchParams({name: 'status', ...params}),
            });
            if (response.status === 403) throw new Error('Splunk denied access. Check admin permissions and refresh your session.');
            if (!response.ok) throw new Error('Splunk connection test failed (HTTP ' + response.status + '). Check the collector installation.');
            const data = await response.json();
            const status = data.entry?.[0]?.content;
            if (!status?.message) throw new Error('No status returned by the collector.');
            return status;
        } catch (error) {
            if (error.name === 'AbortError') throw new Error('The collector did not respond within 15 seconds.');
            if (error instanceof SyntaxError || error instanceof TypeError) {
                throw new Error('Cannot reach the Splunk test endpoint. Check your Splunk Web session.');
            }
            throw error;
        } finally {
            clearTimeout(timer);
        }
    }
}
