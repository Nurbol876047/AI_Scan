/**
 * Личный кабинет без бэкенда: история, избранное, агрегаты (localStorage).
 */
(function (global) {
  var KEY = "phishguard_mvp_v1";

  function defaultState() {
    return { checks: [], favorites: [] };
  }

  function load() {
    try {
      var raw = localStorage.getItem(KEY);
      if (!raw) return defaultState();
      var s = JSON.parse(raw);
      if (!s.checks) s.checks = [];
      if (!s.favorites) s.favorites = [];
      return s;
    } catch (e) {
      return defaultState();
    }
  }

  function save(state) {
    try {
      localStorage.setItem(KEY, JSON.stringify(state));
    } catch (e) {}
  }

  function addCheck(entry) {
    var s = load();
    s.checks.unshift({
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
      ts: Date.now(),
      url: entry.url,
      score: entry.score,
      risk_level: entry.risk_level,
      risk_label_ru: entry.risk_label_ru,
      reasons_short: entry.reasons_short || [],
      is_phishing_flag: entry.score >= 70,
    });
    s.checks = s.checks.slice(0, 250);
    save(s);
    return s.checks[0];
  }

  function clearHistory() {
    var s = load();
    s.checks = [];
    save(s);
  }

  function toggleFavorite(url) {
    var s = load();
    var u = (url || "").trim();
    if (!u) return { favorites: s.favorites, added: false };
    var idx = s.favorites.findIndex(function (f) {
      return f.url === u;
    });
    if (idx >= 0) {
      s.favorites.splice(idx, 1);
      save(s);
      return { favorites: s.favorites, added: false };
    }
    s.favorites.unshift({ url: u, ts: Date.now() });
    s.favorites = s.favorites.slice(0, 100);
    save(s);
    return { favorites: s.favorites, added: true };
  }

  function removeFavorite(url) {
    var s = load();
    s.favorites = s.favorites.filter(function (f) {
      return f.url !== url;
    });
    save(s);
    return s.favorites;
  }

  function isFavorite(url) {
    var s = load();
    return s.favorites.some(function (f) {
      return f.url === url;
    });
  }

  function getStats() {
    var s = load();
    var checks = s.checks;
    var total = checks.length;
    var phishingFound = checks.filter(function (c) {
      return c.is_phishing_flag;
    }).length;
    var sum = checks.reduce(function (a, c) {
      return a + (c.score || 0);
    }, 0);
    var avgRisk = total ? Math.round(sum / total) : 0;
    var byDay = {};
    checks.forEach(function (c) {
      var d = new Date(c.ts);
      var key = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
      byDay[key] = (byDay[key] || 0) + 1;
    });
    return {
      total: total,
      phishingFound: phishingFound,
      avgRisk: avgRisk,
      favoritesCount: s.favorites.length,
      byDay: byDay,
    };
  }

  global.PGStorage = {
    load: load,
    addCheck: addCheck,
    clearHistory: clearHistory,
    toggleFavorite: toggleFavorite,
    removeFavorite: removeFavorite,
    isFavorite: isFavorite,
    getStats: getStats,
  };
})(window);
