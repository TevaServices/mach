// exec.js — one-shot command execution on the machine details page.
//
// The command is sealed in the browser to the machine's E2E key when the
// control plane's setting accepts sealed exec, using the same wasm build of
// internal/e2e the agent and the secrets page use (cmd/_uiseal). The reply is
// opened in this browser too; the control plane only ever sees opaque base64
// and records the placeholder audit row. When E2E is off (or the machine has
// no E2E key, whose warning the page shows), the command is posted plaintext
// through the same UI exec handler, which calls the console API's exec core.
//
// DOM is built with textContent only: command output and server sentences are
// data, never markup.
"use strict";

(() => {
	const PIN_PREFIX = "mach-e2e-pin/";
	let wasmReady = false;

	const readPin = (machine) => {
		try { return window.localStorage.getItem(PIN_PREFIX + machine); } catch (e) { return null; }
	};
	const writePin = (machine, fp) => {
		try { window.localStorage.setItem(PIN_PREFIX + machine, fp); return true; } catch (e) { return false; }
	};

	const callWasm = (fn, args) => {
		if (!wasmReady || typeof window[fn] !== "function") {
			return { error: "the seal support failed to load; reload the page, or use `mach exec` from a configured console" };
		}
		let out;
		try {
			out = window[fn].apply(null, args);
		} catch (e) {
			return { error: "the seal support threw: " + (e && e.message ? e.message : "unknown") };
		}
		if (!out || typeof out.error !== "string") {
			return { error: "the seal support returned an unusable answer" };
		}
		return out;
	};

	const fingerprint = (pubHex) => callWasm("machFingerprint", [pubHex]);

	const setStatus = (text, bad) => {
		const el = document.getElementById("exec-status");
		if (!el) return;
		el.textContent = text;
		el.className = bad ? "error" : "muted";
	};

	const clearRePin = () => {
		const el = document.getElementById("exec-repin-check");
		if (el) el.remove();
	};

	const rePinChallenge = (form, machine, oldFp, newFp) => {
		setStatus(
			"The E2E key for " + machine + " changed since this browser last sealed to it. " +
			"Pinned " + oldFp + "; the control plane now advertises " + newFp + ". " +
			"A machine that re-enrolled looks the same as a substituted key; run nothing until you know which it is. " +
			"To accept the new key, type the machine name below and run again.",
			true
		);
		if (!document.getElementById("exec-repin-check")) {
			const wrap = document.createElement("p");
			wrap.id = "exec-repin-check";
			const label = document.createElement("label");
			label.textContent = "Re-pin: type the machine name ";
			const input = document.createElement("input");
			input.id = "exec-repin-input";
			input.type = "text";
			input.autocomplete = "off";
			label.appendChild(input);
			wrap.appendChild(label);
			const actions = form.querySelector(".row-actions");
			if (actions) form.insertBefore(wrap, actions);
		}
	};

	const appendOutput = (container, res) => {
		const box = document.createElement("div");
		box.className = "exec-output";
		if (res.error) {
			const p = document.createElement("p");
			p.className = "error";
			p.textContent = res.error;
			box.appendChild(p);
		}
		if (typeof res.exit_code === "number") {
			const p = document.createElement("p");
			const badge = document.createElement("span");
			badge.className = "badge " + (res.exit_code === 0 ? "online" : "revoked");
			badge.textContent = "exit " + res.exit_code;
			p.appendChild(badge);
			box.appendChild(p);
		}
		const stdout = typeof res.stdout === "string" ? res.stdout : "";
		const stderr = typeof res.stderr === "string" ? res.stderr : "";
		const addStream = (label, text) => {
			if (!text) return;
			const lp = document.createElement("p");
			lp.className = "snip-label";
			lp.textContent = label;
			const pre = document.createElement("pre");
			pre.className = "audit-snip";
			pre.textContent = text;
			box.appendChild(lp);
			box.appendChild(pre);
		};
		addStream("stdout", stdout);
		addStream("stderr", stderr);
		if (res.stdout_b64 || res.stderr_b64) {
			const p = document.createElement("p");
			p.className = "muted";
			p.textContent = "A stream contained non-UTF-8 bytes; use `mach exec --json` for the exact base64 form.";
			box.appendChild(p);
		}
		if (!res.error && typeof res.exit_code === "number" && !stdout && !stderr) {
			const p = document.createElement("p");
			p.className = "muted";
			p.textContent = "The command produced no output.";
			box.appendChild(p);
		}
		container.textContent = "";
		container.appendChild(box);
	};

	const appendPending = (container, res) => {
		container.textContent = "";
		const box = document.createElement("div");
		box.className = "exec-output";
		const p = document.createElement("p");
		p.className = "notice";
		p.textContent = "Held for approval (#" + res.approval_id + "): " + (res.reason || "the fleet-wide exec policy refused this command") +
			". An operator can approve it on the Approvals page, then run the command again.";
		box.appendChild(p);
		const link = document.createElement("a");
		link.href = "/ui/approvals/history?status=pending";
		link.textContent = "Review pending approvals";
		box.appendChild(link);
		container.appendChild(box);
	};

	const showResult = (container, payload) => {
		if (payload && payload.status === "pending_approval") {
			appendPending(container, payload);
			return;
		}
		if (payload && payload.error) {
			container.textContent = "";
			const p = document.createElement("p");
			p.className = "error";
			p.textContent = payload.error;
			container.appendChild(p);
			return;
		}
		appendOutput(container, payload || {});
	};

	const handleResponse = (res, payload, handle) => {
		const container = document.getElementById("exec-result");
		if (!container) return;
		if (res.status === 202 && payload && payload.status === "pending_approval") {
			appendPending(container, payload);
			return;
		}
		if (!res.ok) {
			container.textContent = "";
			const p = document.createElement("p");
			p.className = "error";
			p.textContent = (payload && payload.error) || "The command request failed.";
			container.appendChild(p);
			return;
		}
		if (payload && payload.sealed_b64) {
			const opened = callWasm("machOpenExec", [handle || "", payload.sealed_b64]);
			if (opened.error) {
				container.textContent = "";
				const p = document.createElement("p");
				p.className = "error";
				p.textContent = "The command ran, but its sealed result could not be opened: " + opened.error;
				container.appendChild(p);
				return;
			}
			let inner = {};
			try { inner = JSON.parse(opened.result); } catch (e) {
				container.textContent = "";
				const p = document.createElement("p");
				p.className = "error";
				p.textContent = "The sealed result was not valid JSON.";
				container.appendChild(p);
				return;
			}
			showResult(container, inner);
			return;
		}
		showResult(container, payload);
	};

	const form = document.getElementById("exec-form");
	const panel = document.getElementById("exec-panel");
	if (!form || !panel) return;

	let execInfo = {};
	try { execInfo = JSON.parse(panel.dataset.machExec || "{}"); } catch (e) { execInfo = {}; }

	form.addEventListener("submit", (ev) => {
		ev.preventDefault();
		const commandEl = form.querySelector('input[name="command"]');
		const timeoutEl = form.querySelector('input[name="timeout"]');
		const injectEl = form.querySelector('input[name="inject_env"]');
		const csrfEl = form.querySelector('input[name="csrf"]');
		const command = commandEl ? commandEl.value.trim() : "";
		const timeout = timeoutEl && parseInt(timeoutEl.value, 10) > 0 ? parseInt(timeoutEl.value, 10) : 30;
		const inject = (injectEl ? injectEl.value : "").split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
		if (!command) {
			setStatus("A command is required.", true);
			return;
		}
		let sealed = "", replyPub = "", handle = "";
		if (execInfo.e2e_enabled && execInfo.pub_e2e) {
			const fpRes = fingerprint(execInfo.pub_e2e);
			if (fpRes.error) {
				setStatus("Could not fingerprint the machine's E2E key: " + fpRes.error, true);
				return;
			}
			const pinned = readPin(execInfo.machine);
			if (pinned && pinned !== fpRes.fingerprint) {
				const input = document.getElementById("exec-repin-input");
				if (!input || input.value !== execInfo.machine) {
					rePinChallenge(form, execInfo.machine, pinned, fpRes.fingerprint);
					return;
				}
				if (!writePin(execInfo.machine, fpRes.fingerprint)) {
					setStatus("The new key is accepted, but this browser could not store the pin.", true);
					return;
				}
				clearRePin();
			} else if (!pinned) {
				writePin(execInfo.machine, fpRes.fingerprint);
			}
			const req = { command: command, timeout: timeout };
			if (inject.length) req.inject_env = inject;
			const out = callWasm("machSealExec", [execInfo.pub_e2e, JSON.stringify(req)]);
			if (out.error) {
				setStatus(out.error, true);
				return;
			}
			sealed = out.sealed;
			replyPub = out.e2e_pub;
			handle = out.handle;
		} else if (execInfo.e2e_enabled && !execInfo.pub_e2e) {
			setStatus("E2E is on but this machine has no E2E key — running in plaintext (re-enroll to enable E2E).", false);
		}

		const values = new URLSearchParams();
		values.set("machine", execInfo.machine || "");
		if (csrfEl) values.set("csrf", csrfEl.value);
		if (sealed) {
			values.set("sealed", sealed);
			values.set("e2e_pub", replyPub);
			values.set("timeout", String(timeout));
		} else {
			values.set("command", command);
			values.set("timeout", String(timeout));
			if (inject.length) values.set("inject_env", inject.join(","));
		}
		setStatus(sealed ? "Running sealed command…" : "Running command…", false);
		fetch("/ui/exec", {
			method: "POST",
			headers: {
				"Content-Type": "application/x-www-form-urlencoded",
				"Accept": "application/json",
				"X-CSRF-Token": csrfEl ? csrfEl.value : "",
			},
			body: values.toString(),
		}).then(async (res) => {
			let payload = null;
			const text = await res.text();
			try { payload = text ? JSON.parse(text) : {}; } catch (e) { payload = { error: "The control plane returned an unreadable response." }; }
			handleResponse(res, payload, handle);
			setStatus("", false);
		}).catch(() => {
			setStatus("The command request could not be delivered; nothing was changed by this browser.", true);
		});
	});

	const start = () => {
		const asset = panel.dataset.machAsset || "";
		const go = new Go();
		WebAssembly.instantiateStreaming(fetch("/static/mach-seal.wasm?v=" + encodeURIComponent(asset)), go.importObject)
			.then((res) => {
				// go.run starts executing synchronously and the Go main registers the
				// functions before it parks; its promise settles only when the program
				// exits, which this one never does on purpose.
				go.run(res.instance).catch(() => {});
				wasmReady = true;
				if (execInfo.e2e_enabled && execInfo.pub_e2e) {
					setStatus("Sealed in browser.", false);
				}
			})
			.catch((err) => {
				setStatus("Seal support failed to load (" + (err && err.message ? err.message : "unknown") + "); sealed commands need a reload or `mach exec`.", true);
			});
	};
	start();
})();
