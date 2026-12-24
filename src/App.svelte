<script>
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import ConsentCard from "./ConsentCard.svelte";
  import Settings from "./Settings.svelte";

  let pending = null;
  let showSettings = false;

  let token = "";
  let endpoint = "";
  let error = "";

  async function refresh() {
    try {
      // The first call also tells the Bridge this window can show cards.
      pending = await invoke("consent_pending");
    } catch (e) {
      error = String(e);
    }
  }

  onMount(async () => {
    try {
      await listen("consent-changed", refresh);
      await refresh();
      token = await invoke("get_token");
      endpoint = await invoke("get_endpoint");
    } catch (e) {
      error = String(e);
    }
  });
</script>

<main>
  <h1>APF Bridge</h1>
  {#if pending}
    {#key pending.id}<ConsentCard {pending} />{/key}
  {/if}
  <p>APF connects to <code>{endpoint}</code> (localhost only).</p>
  <h2>Auth token</h2>
  {#if error}
    <p class="err">{error}</p>
  {:else}
    <p><code class="token">{token}</code></p>
    <p>Set this as <code>APF_BRIDGE_TOKEN</code> in APF. It changes each time the Bridge starts.</p>
  {/if}
  <button on:click={() => (showSettings = !showSettings)}>
    {showSettings ? "Hide settings" : "Settings"}
  </button>
  {#if showSettings}<Settings />{/if}
</main>

<style>
  main {
    font-family: system-ui, sans-serif;
    padding: 1rem;
  }
  .token {
    word-break: break-all;
    background: #f4f4f4;
    padding: 0.5rem;
    user-select: all;
  }
  .err {
    color: #b30000;
  }
</style>
