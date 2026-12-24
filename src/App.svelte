<script>
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  let token = "";
  let error = "";

  onMount(async () => {
    try {
      token = await invoke("get_token");
    } catch (e) {
      error = String(e);
    }
  });
</script>

<main>
  <h1>APF Bridge</h1>
  <p>HTTP bridge listening on <code>127.0.0.1:17654</code> (localhost only).</p>
  <h2>Auth token</h2>
  {#if error}
    <p class="err">{error}</p>
  {:else}
    <p><code class="token">{token}</code></p>
    <p>Copy this token once into APF to authenticate.</p>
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
