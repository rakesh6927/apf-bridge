<script>
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  let token = "";
  let endpoint = "";
  let error = "";

  onMount(async () => {
    try {
      token = await invoke("get_token");
      endpoint = await invoke("get_endpoint");
    } catch (e) {
      error = String(e);
    }
  });
</script>

<main>
  <h1>APF Bridge</h1>
  <p>APF connects to <code>{endpoint}</code> (localhost only).</p>
  <h2>Auth token</h2>
  {#if error}
    <p class="err">{error}</p>
  {:else}
    <p><code class="token">{token}</code></p>
    <p>Set this as <code>APF_BRIDGE_TOKEN</code> in APF. It changes each time the Bridge starts.</p>
  {/if}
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
