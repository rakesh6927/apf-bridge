<script>
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  const PAGE = 25;
  let capabilities = $state([]);
  let mode = $state("off");
  let chosen = $state([]);
  let rules = $state([]);
  let rows = $state([]);
  let offset = $state(0);
  let filter = $state({ capability: "", decision: "", resolver: "" });
  let draft = $state({ capability: "frida.attach", udid_pattern: "", package_pattern: "*", decision: "deny" });
  let error = $state("");

  async function guard(work) {
    try {
      error = "";
      await work();
    } catch (e) {
      error = String(e);
    }
  }
  const loadRules = async () => (rules = await invoke("list_rules"));
  const loadAudit = async () =>
    (rows = await invoke("list_audit", { ...filter, offset, limit: PAGE }));
  const saveAutonomy = () =>
    guard(async () => {
      const posture =
        mode === "off" ? "off" : mode === "*" ? "*" : `capabilities: ${chosen.join(", ")}`;
      await invoke("set_autonomy", { posture });
    });
  const addRule = () =>
    guard(async () => {
      await invoke("add_rule", { rule: { ...draft } });
      await loadRules();
    });
  const removeRule = (id) =>
    guard(async () => {
      await invoke("delete_rule", { id });
      await loadRules();
    });
  // Delete + re-add: the draft takes the old values for editing.
  const editRule = (r) => {
    draft = {
      capability: r.capability,
      udid_pattern: r.udid_pattern,
      package_pattern: r.package_pattern,
      decision: r.decision,
    };
    removeRule(r.id);
  };
  const page = (delta) => {
    offset = Math.max(0, offset + delta);
    guard(loadAudit);
  };

  onMount(() =>
    guard(async () => {
      capabilities = await invoke("list_capabilities");
      const posture = await invoke("get_autonomy");
      if (posture.startsWith("capabilities:")) {
        mode = "capabilities";
        chosen = posture.slice(13).split(",").map((s) => s.trim()).filter(Boolean);
      } else {
        mode = posture;
      }
      await loadRules();
      await loadAudit();
    }),
  );
</script>

<h2>Autonomy &amp; consent</h2>
{#if error}<p class="err">{error}</p>{/if}
<p>
  <select bind:value={mode}>
    <option value="off">Off: always ask</option>
    <option value="capabilities">Selected capabilities</option>
    <option value="*">All non-destructive</option>
  </select>
  <button onclick={saveAutonomy}>Save</button>
</p>
{#if mode === "capabilities"}
  {#each capabilities.filter(([, destructive]) => !destructive) as [name] (name)}
    <label class="block"><input type="checkbox" value={name} bind:group={chosen} /> {name}</label>
  {/each}
{/if}

<h3>Saved rules</h3>
<ul>
  {#each rules as r (r.id)}
    <li>
      {r.decision} {r.capability} · {r.udid_pattern} · {r.package_pattern} · used {r.match_count}×
      <button onclick={() => editRule(r)}>Edit</button>
      <button onclick={() => removeRule(r.id)}>Delete</button>
    </li>
  {/each}
</ul>
<p>
  <select bind:value={draft.decision}><option>deny</option><option>allow</option></select>
  <input bind:value={draft.capability} placeholder="capability" />
  <input bind:value={draft.udid_pattern} placeholder="device or *" />
  <input bind:value={draft.package_pattern} placeholder="package or *" />
  <button onclick={addRule}>Add rule</button>
</p>

<h3>Audit log</h3>
<p>
  <input bind:value={filter.capability} placeholder="capability" />
  <input bind:value={filter.decision} placeholder="decision" />
  <input bind:value={filter.resolver} placeholder="resolver" />
  <button onclick={() => { offset = 0; guard(loadAudit); }}>Filter</button>
</p>
<table>
  <tbody>
    {#each rows as r (r.id)}
      <tr>
        <td>{r.ts}</td><td>{r.capability}</td><td>{r.udid ?? ""}</td>
        <td>{r.decision}</td><td>{r.resolver}</td><td>{r.reason ?? ""}</td>
      </tr>
    {/each}
  </tbody>
</table>
<button onclick={() => page(-PAGE)} disabled={offset === 0}>Newer</button>
<button onclick={() => page(PAGE)} disabled={rows.length < PAGE}>Older</button>

<style>
  .block { display: block; }
  td { font-size: 0.8rem; padding-right: 0.5rem; }
  .err { color: #b30000; }
</style>
