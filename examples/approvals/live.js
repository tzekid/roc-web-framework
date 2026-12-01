const queue = document.getElementById("queue");
if (queue) {
  const events = new EventSource("/events?after=" + queue.dataset.cursor);
  let fetching = false;
  let changed = false;
  events.addEventListener("revision", async () => {
    changed = true;
    if (fetching) return;
    fetching = true;
    try {
      while (changed) {
        changed = false;
        const response = await fetch("/", {cache: "no-store"});
        if (!response.ok) return;
        const doc = new DOMParser().parseFromString(await response.text(), "text/html");
        queue.replaceChildren(...doc.getElementById("queue").children);
      }
    } finally { fetching = false; }
  });
  window.addEventListener("pagehide", () => events.close(), {once: true});
}
