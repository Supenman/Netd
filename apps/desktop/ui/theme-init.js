(() => {
  try {
    const pref = localStorage.getItem("netd.theme");
    let resolved = "light";
    if (pref === "dark" || pref === "light") {
      resolved = pref;
    } else if (pref === "system") {
      resolved = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
    }
    document.documentElement.setAttribute("data-theme", resolved);
  } catch {}
})();
