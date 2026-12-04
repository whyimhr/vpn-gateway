// Copy buttons: data-copy holds the id of the element whose text is copied
const status = document.getElementById("copy-status");
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const el = document.getElementById(btn.dataset.copy);
    try {
      await navigator.clipboard.writeText(el.textContent.trim());
      btn.dataset.state = "done";
      status.textContent = "Copied";
    } catch {
      // No clipboard access (insecure context, denied permission): select the text for a manual copy
      getSelection().selectAllChildren(el);
      status.textContent = "Selected, press Ctrl+C to copy";
    }
    setTimeout(() => { delete btn.dataset.state; status.textContent = ""; }, 1600);
  });
});
