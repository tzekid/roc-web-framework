const initial = document.getElementById("queue");
if (initial) {
  const events = new EventSource("/patches?after=" + initial.dataset.cursor);
  events.addEventListener("datastar-patch-elements", ({data}) => {
    const markup = data.split("\n").filter(line => line.startsWith("elements "))
      .map(line => line.slice(9)).join("\n");
    const doc = new DOMParser().parseFromString(markup, "text/html");
    const next = doc.getElementById("queue");
    if (next) document.getElementById("queue").replaceWith(next);
  });
  window.addEventListener("pagehide", () => events.close(), {once: true});
}
