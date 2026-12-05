(() => {
  try {
    const t = localStorage.getItem("netd.theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    }
  } catch {}
})();
