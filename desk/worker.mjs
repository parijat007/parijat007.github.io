// Watchfloor cloud desk: the Worker's entry point. The logic is in desk.mjs (the Workers runtime reads every named
// export of this module as an entry point, so this file exports only the handler). See mac/DESK_CLOUD.md.
import { handle, sweep } from "./desk.mjs";

export default {
  async fetch(request, env) {
    return handle(request, env, fetch);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(sweep(env, fetch));       // every 2 minutes (wrangler.toml): restart the desk for pending approvals
  },
};
