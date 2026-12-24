<script>
  import { onDestroy } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { answer, canAlways, secondsLeft } from "./consent.js";

  let { pending } = $props();
  let card = $derived(pending.card);
  let anyDevice = $state(false);
  let anyPackage = $state(false);
  let error = $state("");
  const shownAt = Date.now();
  let now = $state(shownAt);
  const tick = setInterval(() => (now = Date.now()), 500);
  onDestroy(() => clearInterval(tick));

  async function respond(choice) {
    try {
      const ok = await invoke("consent_answer", {
        id: pending.id,
        answer: answer(choice, anyDevice, anyPackage),
      });
      if (!ok) error = "This request already expired; nothing was allowed.";
    } catch (e) {
      error = String(e);
    }
  }
</script>

<section>
  {#if card.destructive}<p class="banner">Destructive: this can change the device or target.</p>{/if}
  <h2>{card.capability}</h2>
  <p>Device: {card.udid ?? "not specified"}</p>
  <p class="summary">{card.summary}</p>
  <details open>
    <summary>Details</summary>
    <pre>{JSON.stringify(card.details, null, 2)}</pre>
  </details>
  <p>Refused automatically in {secondsLeft(shownAt, card.timeout_ms, now)} s.</p>
  <button onclick={() => respond("deny")}>Deny</button>
  <button onclick={() => respond("once")}>Allow once</button>
  <button onclick={() => respond("scan")}>Allow this scan</button>
  <button onclick={() => respond("always")} disabled={!canAlways(card, anyDevice, anyPackage)}>
    Allow always
  </button>
  {#if card.can_always}
    <p>
      <label><input type="checkbox" bind:checked={anyDevice} /> any device</label>
      {#if card.package}
        <label><input type="checkbox" bind:checked={anyPackage} /> any package</label>
      {/if}
    </p>
  {/if}
  {#if error}<p class="err">{error}</p>{/if}
</section>

<style>
  section { border: 2px solid #444; padding: 0.75rem; margin-bottom: 1rem; }
  .banner { background: #b30000; color: #fff; padding: 0.4rem; }
  .summary { white-space: pre-wrap; word-break: break-all; }
  pre { white-space: pre-wrap; word-break: break-all; background: #f4f4f4; padding: 0.5rem; }
  button { margin-right: 0.4rem; }
  .err { color: #b30000; }
</style>
