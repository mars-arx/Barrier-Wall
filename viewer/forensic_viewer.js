/* Barrier Wall — Strictly Read-Only Forensic Inspector (JavaScript)
 * Constitutional Rule: ZERO authorization, ZERO mutation, ZERO live Sentinel execution.
 * Renders immutable SEALED_EVIDENCE_ZONE audit bundles offline using standard monospace fonts.
 */
(function () {
  "use strict";

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderBundle(bundle) {
    const summaryEl = document.getElementById("summary-banner");
    const testsEl = document.getElementById("acceptance-table-body");
    const proofsEl = document.getElementById("contradiction-proofs");
    const traceEl = document.getElementById("trace-table-body");

    summaryEl.innerHTML =
      "<strong>READ-ONLY FORENSIC VIEW</strong> | Schema: " + escapeHtml(bundle.schema_version) +
      " | Pool: " + escapeHtml(bundle.control_symbol_pool_status) +
      " | Seeds Executed: <strong>" + escapeHtml(bundle.fault_campaign.seeds_executed) + "</strong>" +
      " | Invariant Violations: <strong>" + escapeHtml(bundle.fault_campaign.invariant_violations) + "</strong>" +
      "<br/><span class='warn'>Boundary: " + escapeHtml(bundle.qualification_boundary) + "</span>";

    testsEl.innerHTML = "";
    Object.keys(bundle.acceptance_tests).forEach(function (key) {
      const tr = document.createElement("tr");
      tr.innerHTML = "<td><strong>" + escapeHtml(key) + "</strong></td><td class='pass'>" + escapeHtml(bundle.acceptance_tests[key]) + "</td>";
      testsEl.appendChild(tr);
    });

    proofsEl.innerHTML = "";
    bundle.contradiction_proofs.forEach(function (proof) {
      const div = document.createElement("div");
      div.className = "proof-card";
      div.innerHTML =
        "<div class='danger'><strong>" + escapeHtml(proof.proof_type) + " -> " + escapeHtml(proof.verdict) + "</strong></div>" +
        "<div>First Diverging Byte Offset: <strong>" + escapeHtml(proof.first_diverging_byte_offset) + "</strong></div>" +
        "<div>Primary Slot " + escapeHtml(proof.primary_direct_slot) + " SHA-256: <code>" + escapeHtml(proof.primary_master_sha256) + "</code></div>" +
        "<div>Secondary Slot " + escapeHtml(proof.secondary_direct_slot) + " SHA-256: <code>" + escapeHtml(proof.secondary_master_sha256) + "</code></div>";
      proofsEl.appendChild(div);
    });

    traceEl.innerHTML = "";
    bundle.causal_tick_trace.forEach(function (row) {
      const tr = document.createElement("tr");
      tr.innerHTML =
        "<td>" + escapeHtml(row.causal_tick) + "</td>" +
        "<td>" + escapeHtml(row.epoch_identifier) + "</td>" +
        "<td>" + escapeHtml(row.event) + "</td>" +
        "<td>" + escapeHtml(row.gate_effect) + "</td>" +
        "<td>" + escapeHtml(row.cause_disposition) + "</td>" +
        "<td>" + escapeHtml(row.grow_only_veto_set.join(", ") || "NONE_EMPTY_SET") + "</td>";
      traceEl.appendChild(tr);
    });
  }

  window.addEventListener("DOMContentLoaded", function () {
    const embedded = document.getElementById("embedded-sample-bundle");
    if (embedded && embedded.textContent.trim().length > 0) {
      renderBundle(JSON.parse(embedded.textContent));
    }
    const picker = document.getElementById("bundle-file-input");
    if (picker) {
      picker.addEventListener("change", function (ev) {
        const file = ev.target.files && ev.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = function (loadEv) {
          renderBundle(JSON.parse(String(loadEv.target.result)));
        };
        reader.readAsText(file);
      });
    }
  });
})();
