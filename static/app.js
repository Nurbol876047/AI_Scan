(function () {
  var form = document.getElementById("form");
  var input = document.getElementById("url-input");
  var btn = document.getElementById("btn-submit");
  var btnFav = document.getElementById("btn-fav");
  var result = document.getElementById("result");
  var errorEl = document.getElementById("error");
  var loadingEl = document.getElementById("loading");
  var riskPill = document.getElementById("risk-pill");
  var scoreFill = document.getElementById("score-fill");
  var riskEmojiLg = document.getElementById("risk-emoji-lg");
  var riskScoreNum = document.getElementById("risk-score-num");
  var riskSubLabel = document.getElementById("risk-sub-label");
  var subScores = document.getElementById("sub-scores");
  var reasonsList = document.getElementById("reasons-list");
  var reasonsEmpty = document.getElementById("reasons-empty");
  var intelGrid = document.getElementById("intel-grid");
  var blockTyposquat = document.getElementById("block-typosquat");
  var typosquatLine = document.getElementById("typosquat-line");
  var blockGeo = document.getElementById("block-geo");
  var geoLine = document.getElementById("geo-line");
  var blockRedirect = document.getElementById("block-redirect");
  var blockMl = document.getElementById("block-ml");
  var blockSsl = document.getElementById("block-ssl");
  var blockWhois = document.getElementById("block-whois");
  var redirectLine = document.getElementById("redirect-line");
  var mlLine = document.getElementById("ml-line");
  var featureList = document.getElementById("feature-list");
  var sslLines = document.getElementById("ssl-lines");
  var whoisLines = document.getElementById("whois-lines");
  var factorsUl = document.getElementById("factors");
  var disclaimerEl = document.getElementById("disclaimer");
  var aiBlock = document.getElementById("ai-block");
  var aiText = document.getElementById("ai-text");
  var aiGeoAside = document.getElementById("ai-geo-aside");
  var aiMeta = document.getElementById("ai-meta");

  var navTabs = document.querySelectorAll(".nav-tab");
  var views = {
    scan: document.getElementById("view-scan"),
    cabinet: document.getElementById("view-cabinet"),
  };
  var historyList = document.getElementById("history-list");
  var favList = document.getElementById("fav-list");
  var btnClearHistory = document.getElementById("btn-clear-history");
  var kpiTotal = document.getElementById("kpi-total");
  var kpiPhish = document.getElementById("kpi-phish");
  var kpiAvg = document.getElementById("kpi-avg");
  var kpiFav = document.getElementById("kpi-fav");

  var voiceFab = document.getElementById("voice-fab");
  var voiceHint = document.getElementById("voice-hint");

  var activityChart = null;
  var lastData = null;

  function showView(name) {
    navTabs.forEach(function (t) {
      t.classList.toggle("active", t.getAttribute("data-view") === name);
    });
    Object.keys(views).forEach(function (k) {
      if (views[k]) views[k].classList.toggle("hidden", k !== name);
    });
    if (name === "cabinet") refreshCabinet();
  }

  navTabs.forEach(function (t) {
    t.addEventListener("click", function () {
      showView(t.getAttribute("data-view") || "scan");
    });
  });

  function showError(msg) {
    errorEl.textContent = msg;
    errorEl.hidden = false;
    result.hidden = true;
  }

  function hideError() {
    errorEl.hidden = true;
  }

  function updateFavButton() {
    var u = input.value.trim();
    btnFav.classList.toggle("active", u && window.PGStorage && PGStorage.isFavorite(u));
  }

  input.addEventListener("input", updateFavButton);

  btnFav.addEventListener("click", function () {
    if (!window.PGStorage) return;
    var u = input.value.trim();
    if (!u) return;
    var r = PGStorage.toggleFavorite(u);
    btnFav.classList.toggle("active", r.added);
    refreshCabinet();
    refreshDashboard();
  });

  btnClearHistory.addEventListener("click", function () {
    if (!window.PGStorage) return;
    if (confirm("Удалить всю историю проверок в этом браузере?")) {
      PGStorage.clearHistory();
      refreshCabinet();
      refreshDashboard();
    }
  });

  function fmtIsoRuUtc(iso) {
    if (!iso) return "—";
    var ms = Date.parse(iso);
    if (isNaN(ms)) return String(iso);
    return new Date(ms).toLocaleString("ru-RU", {
      day: "numeric",
      month: "long",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      timeZone: "UTC",
    });
  }

  function intelRow(label, value, plain) {
    var row = document.createElement("div");
    row.className = "intel-row";
    var lb = document.createElement("div");
    lb.className = "intel-row-label";
    lb.textContent = label;
    var val = document.createElement("div");
    val.className = "intel-row-value" + (plain ? " plain" : "");
    val.textContent = value;
    row.appendChild(lb);
    row.appendChild(val);
    return row;
  }

  function fmtFeatures(obj) {
    if (!obj || typeof obj !== "object") return [];
    return Object.keys(obj).map(function (k) {
      var v = obj[k];
      var num = typeof v === "number" ? v.toFixed(3) : String(v);
      return k + ": " + num;
    });
  }

  function renderReasons(data) {
    reasonsList.innerHTML = "";
    var items = data.reasons_short || [];
    if (!items.length) {
      reasonsEmpty.hidden = false;
      return;
    }
    reasonsEmpty.hidden = true;
    items.forEach(function (text) {
      var li = document.createElement("li");
      li.textContent = text;
      reasonsList.appendChild(li);
    });
  }

  function renderRedirect(data) {
    blockRedirect.hidden = false;
    var red = data.redirects || {};
    if (!red.ok) {
      redirectLine.textContent = red.error ? "Редиректы: " + red.error : "Редиректы не удалось проследить.";
      return;
    }
    var hops = red.hops != null ? red.hops : 0;
    var cross = red.cross_domain ? "да" : "нет";
    var finalU = red.final_url || "—";
    redirectLine.textContent =
      "Переходов: " + hops + ". Смена домена: " + cross + ". Финальный URL: " + finalU;
  }

  function renderTyposquatGeo(data) {
    if (blockTyposquat && typosquatLine) {
      blockTyposquat.hidden = false;
      var ty = data.typosquat || {};
      if (ty.suspicious) {
        typosquatLine.innerHTML =
          "⚠️ Похож на: <strong>" +
          (ty.similar_to || "—") +
          "</strong> (Левенштейн: " +
          (ty.distance != null ? ty.distance : "—") +
          ").";
      } else {
        typosquatLine.textContent =
          "Сильной похожести домена на известные бренды не найдено (сравнение с топ-списком).";
      }
    }
    if (blockGeo && geoLine) {
      blockGeo.hidden = false;
      var g = data.geo || {};
      if (g.ok) {
        var line =
          "IP: " +
          (g.ip || "—") +
          ". Страна: " +
          (g.flag_emoji || "") +
          " " +
          (g.country || "—") +
          " (" +
          (g.country_code || "") +
          ").";
        if (g.suspicious) {
          line += " ⚠️ " + (g.suspicious_reason || "Подозрительное сочетание тематики и страны.");
        }
        geoLine.textContent = line;
      } else {
        geoLine.textContent = g.error ? "Геолокация: " + g.error : "Геолокация недоступна.";
      }
    }
  }

  function renderAi(data) {
    if (!aiBlock || !aiText) return;
    var ai = data.ai_explanation || {};
    var t = ai.text || "";
    if (!t) {
      aiBlock.hidden = true;
      if (aiGeoAside) {
        aiGeoAside.hidden = true;
        aiGeoAside.textContent = "";
      }
      return;
    }
    aiBlock.hidden = false;
    aiText.textContent = t;
    if (aiGeoAside) {
      var aside = ai.geo_aside || "";
      if (aside) {
        aiGeoAside.textContent = aside;
        aiGeoAside.hidden = false;
      } else {
        aiGeoAside.textContent = "";
        aiGeoAside.hidden = true;
      }
    }
    if (aiMeta) {
      aiMeta.textContent = "";
      aiMeta.hidden = true;
    }
  }

  function renderIntel(data) {
    intelGrid.hidden = false;
    blockMl.hidden = false;
    blockSsl.hidden = false;
    blockWhois.hidden = false;

    renderTyposquatGeo(data);
    renderRedirect(data);

    var ml = data.ml || {};
    var pct =
      ml.phishing_percent != null
        ? ml.phishing_percent
        : Math.round((ml.phishing_probability || 0) * 1000) / 10;
    mlLine.textContent = "Вероятность фишинга по признакам ссылки: ~" + pct + "%.";

    featureList.innerHTML = "";
    fmtFeatures(ml.features)
      .slice(0, 14)
      .forEach(function (t) {
        var li = document.createElement("li");
        li.textContent = t;
        featureList.appendChild(li);
      });

    var ssl = data.ssl || {};
    if (sslLines) {
      sslLines.innerHTML = "";
      if (data.url_insecure_scheme) {
        sslLines.appendChild(
          intelRow(
            "Важно",
            "Ссылка открывается по HTTP: соединение небезопасно, трафик между вами и сайтом не шифруется. " +
              "Блок ниже про сертификат сервера на защищённом порту не отменяет того, что именно эта ссылка без шифрования.",
            true
          )
        );
      }
      if (ssl.skipped) {
        sslLines.appendChild(intelRow("Статус", ssl.reason || "SSL не проверялся.", true));
      } else if (ssl.ok && ssl.has_tls) {
        if (ssl.subject_cn) sslLines.appendChild(intelRow("Кому выдан (CN)", ssl.subject_cn, true));
        if (ssl.issuer_cn) sslLines.appendChild(intelRow("Кто выдал (издатель)", ssl.issuer_cn, true));
        if (ssl.san_dns && ssl.san_dns.length) {
          var san = ssl.san_dns.slice(0, 12).join(", ") + (ssl.san_dns.length > 12 ? "…" : "");
          sslLines.appendChild(
            intelRow("Доп. имена (SAN)", san, false)
          );
        }
        if (ssl.valid_from_utc && ssl.valid_to_utc) {
          sslLines.appendChild(
            intelRow(
              "Срок действия (UTC)",
              "с " + fmtIsoRuUtc(ssl.valid_from_utc) + " по " + fmtIsoRuUtc(ssl.valid_to_utc) + ".",
              true
            )
          );
        }
        if (ssl.serial_number) sslLines.appendChild(intelRow("Серийный номер", String(ssl.serial_number), false));
        if (ssl.signature_algorithm) {
          var alg = String(ssl.signature_algorithm).replace(/-/g, " ");
          sslLines.appendChild(intelRow("Подпись", alg + " — каким алгоритмом подписан сертификат.", true));
        }
        if (ssl.self_signed === true) {
          sslLines.appendChild(intelRow("Вывод", "Сертификат самоподписанный: браузер не доверяет таким по умолчанию.", true));
        } else if (ssl.self_signed === false) {
          sslLines.appendChild(
            intelRow(
              "Вывод",
              "Обычная выдача: издатель и владелец разные — так бывает у Let's Encrypt и у платных ЦС.",
              true
            )
          );
        }
        if (ssl.cert_expired) sslLines.appendChild(intelRow("Внимание", "Срок действия сертификата истёк.", true));
        if (ssl.not_yet_valid) sslLines.appendChild(intelRow("Внимание", "Срок действия ещё не наступил.", true));
        if (!ssl.subject_cn && !ssl.issuer_cn && sslLines.children.length === 0) {
          sslLines.appendChild(intelRow("Статус", "TLS на порту 443 есть; детали сертификата недоступны.", true));
        }
      } else {
        sslLines.appendChild(intelRow("Ошибка", ssl.error || "TLS недоступен", true));
      }
    }

    var w = data.whois || {};
    if (whoisLines) {
      whoisLines.innerHTML = "";
      if (w.skipped) {
        whoisLines.appendChild(intelRow("Статус", w.reason || "WHOIS не запрашивался.", true));
      } else if (w.ok && w.age_days != null) {
        whoisLines.appendChild(intelRow("Домен", w.queried_domain || "—", true));
        whoisLines.appendChild(
          intelRow(
            "Дата регистрации",
            (w.creation_date || "—") + " (по данным реестра)",
            true
          )
        );
        whoisLines.appendChild(
          intelRow(
            "Возраст",
            "примерно " + w.age_days + " дн. с даты регистрации",
            true
          )
        );
        if (w.source) {
          whoisLines.appendChild(
            intelRow(
              "Источник",
              w.source === "rdap" ? "RDAP (публичный каталог)" : "WHOIS-ответ",
              true
            )
          );
        }
      } else {
        whoisLines.appendChild(intelRow("Статус", "Дату регистрации не удалось получить.", true));
        whoisLines.appendChild(intelRow("Подробности", w.error || "нет данных", true));
      }
    }

    var h = data.heuristic_score;
    if (h != null) {
      subScores.hidden = false;
      var cm = data.combined_ml != null ? data.combined_ml : "";
      subScores.textContent =
        "Эвристика: " +
        h +
        "/100. Комбинированный балл по странице и признакам ссылки: " +
        cm +
        ".";
    } else {
      subScores.hidden = true;
    }
  }

  function renderResult(data) {
    lastData = data;
    result.hidden = false;
    var s = data.risk_score != null ? data.risk_score : data.score;
    riskScoreNum.textContent = String(s);
    scoreFill.style.width = s + "%";
    if (s >= 70) {
      scoreFill.style.background = "linear-gradient(90deg, #ff6b6b, #ffb84d)";
    } else if (s >= 40) {
      scoreFill.style.background = "linear-gradient(90deg, #ffb84d, #3dff9a)";
    } else {
      scoreFill.style.background = "";
    }
    riskEmojiLg.textContent = data.risk_emoji || "⚪";
    riskSubLabel.textContent = data.risk_label_ru || "—";
    riskPill.textContent = data.risk_label_ru || "—";
    riskPill.className = "risk-pill " + (data.risk_level || "minimal");
    renderReasons(data);
    renderAi(data);
    renderIntel(data);
    factorsUl.innerHTML = "";
    (data.factors || []).forEach(function (f) {
      var li = document.createElement("li");
      li.textContent = f.text;
      if (f.weight) {
        var w = document.createElement("span");
        w.className = "weight";
        w.textContent = f.weight > 0 ? "(+" + f.weight + ")" : "(" + f.weight + ")";
        li.appendChild(w);
      }
      factorsUl.appendChild(li);
    });
    disclaimerEl.textContent = data.disclaimer || "";
    updateFavButton();
  }

  function speakReport(data) {
    if (!window.speechSynthesis) return;
    var score = data.risk_score != null ? data.risk_score : data.score;
    var verdict = "";
    if (score >= 70) {
      verdict = "Обнаружены признаки фишинга. ";
    } else if (score >= 40) {
      verdict = "Средний уровень подозрительности, будьте осторожны. ";
    } else {
      verdict = "По доступным данным сайт выглядит относительно безопасным. ";
    }
    var ai = data.ai_explanation || {};
    var body = "";
    if (ai.text) {
      body = ai.text.length > 350 ? ai.text.slice(0, 350) + "…" : ai.text;
    } else {
      body =
        "Оценка риска " +
        score +
        " из ста. " +
        (data.risk_label_ru || "") +
        ". " +
        ((data.reasons_short || []).slice(0, 4).join(". ") || "Дополнительных причин нет.");
    }
    var text = verdict + body;
    var u = new SpeechSynthesisUtterance(text);
    u.lang = "ru-RU";
    u.rate = 0.97;
    speechSynthesis.cancel();
    speechSynthesis.speak(u);
  }

  async function runAnalyze(url, opts) {
    opts = opts || {};
    hideError();
    var trimmed = (url || "").trim();
    if (!trimmed) {
      showError("Введите ссылку.");
      return null;
    }

    btn.disabled = true;
    loadingEl.hidden = false;
    result.hidden = true;
    if (voiceHint) {
      voiceHint.hidden = true;
      voiceHint.textContent = "";
    }

    try {
      var res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: trimmed }),
      });
      var data = await res.json();

      if (!data.ok) {
        showError(data.error || "Ошибка анализа");
        return null;
      }

      renderResult(data);

      if (window.PGStorage) {
        PGStorage.addCheck({
          url: data.url || trimmed,
          score: data.risk_score != null ? data.risk_score : data.score,
          risk_level: data.risk_level,
          risk_label_ru: data.risk_label_ru,
          reasons_short: data.reasons_short || [],
        });
      }

      if (opts.voice) speakReport(data);
      return data;
    } catch (err) {
      showError("Нет связи с сервером. Запустите: python app.py");
      return null;
    } finally {
      loadingEl.hidden = true;
      btn.disabled = false;
    }
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    runAnalyze(input.value, { voice: false });
  });

  function refreshCabinet() {
    if (!window.PGStorage) return;
    var s = PGStorage.load();

    favList.innerHTML = "";
    s.favorites.forEach(function (f) {
      var li = document.createElement("li");
      li.className = "cabinet-item";
      var span = document.createElement("span");
      span.textContent = f.url;
      span.className = "cabinet-url";
      span.addEventListener("click", function () {
        input.value = f.url;
        showView("scan");
        runAnalyze(f.url, { voice: false });
      });
      var rm = document.createElement("button");
      rm.type = "button";
      rm.className = "btn btn-tiny";
      rm.textContent = "×";
      rm.addEventListener("click", function () {
        PGStorage.removeFavorite(f.url);
        refreshCabinet();
        refreshDashboard();
        updateFavButton();
      });
      li.appendChild(span);
      li.appendChild(rm);
      favList.appendChild(li);
    });

    historyList.innerHTML = "";
    s.checks.forEach(function (c) {
      var li = document.createElement("li");
      li.className = "cabinet-item history-row";
      var left = document.createElement("div");
      var score = document.createElement("strong");
      score.textContent = c.score + "/100";
      score.className = "history-score " + (c.score >= 70 ? "high" : "");
      var u = document.createElement("span");
      u.textContent = c.url;
      u.className = "cabinet-url";
      u.addEventListener("click", function () {
        input.value = c.url;
        showView("scan");
        runAnalyze(c.url, { voice: false });
      });
      var meta = document.createElement("div");
      meta.className = "history-meta";
      var d = new Date(c.ts);
      meta.textContent = d.toLocaleString("ru-RU", {
        day: "2-digit",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      });
      left.appendChild(score);
      left.appendChild(u);
      li.appendChild(left);
      li.appendChild(meta);
      historyList.appendChild(li);
    });
  }

  function last14DaysKeys() {
    var keys = [];
    var now = new Date();
    for (var i = 13; i >= 0; i--) {
      var d = new Date(now);
      d.setDate(d.getDate() - i);
      var key =
        d.getFullYear() +
        "-" +
        String(d.getMonth() + 1).padStart(2, "0") +
        "-" +
        String(d.getDate()).padStart(2, "0");
      keys.push(key);
    }
    return keys;
  }

  function refreshDashboard() {
    if (!window.PGStorage) return;
    var st = PGStorage.getStats();
    kpiTotal.textContent = String(st.total);
    kpiPhish.textContent = String(st.phishingFound);
    kpiAvg.textContent = String(st.avgRisk);
    kpiFav.textContent = String(st.favoritesCount);

    var canvas = document.getElementById("activity-chart");
    if (!canvas || typeof Chart === "undefined") return;

    var labels = last14DaysKeys();
    var values = labels.map(function (k) {
      return st.byDay[k] || 0;
    });

    if (activityChart) {
      activityChart.destroy();
      activityChart = null;
    }

    var ctx = canvas.getContext("2d");
    activityChart = new Chart(ctx, {
      type: "line",
      data: {
        labels: labels.map(function (k) {
          return k.slice(5);
        }),
        datasets: [
          {
            label: "Проверок в день",
            data: values,
            borderColor: "rgba(61, 255, 154, 0.9)",
            backgroundColor: "rgba(61, 255, 154, 0.12)",
            fill: true,
            tension: 0.25,
            pointRadius: 3,
          },
        ],
      },
      options: {
        responsive: true,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            ticks: { color: "#8b9cb3", maxRotation: 45 },
            grid: { color: "rgba(30, 42, 58, 0.8)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#8b9cb3", stepSize: 1 },
            grid: { color: "rgba(30, 42, 58, 0.8)" },
          },
        },
      },
    });
  }

  /* ----- Голос: при API-ключе — запись → /api/transcribe; иначе Web Speech ----- */
  var voiceRecording = false;

  function dismissVoiceHint() {
    if (!voiceHint) return;
    voiceHint.textContent = "";
    voiceHint.hidden = true;
  }

  /** Без сообщения об ошибке: пробуем встроенное распознавание или просто скрываем подсказку. */
  function recoverVoiceAfterTranscribeFail() {
    var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SR) {
      runWebSpeechRecognition();
      return;
    }
    dismissVoiceHint();
  }

  function pgServerVoiceEnabled() {
    return window.__PG_SERVER_VOICE === true;
  }

  function extractUrlFromSpeech(text) {
    if (!text) return null;
    var low = text.trim();
    var m = low.match(/https?:\/\/[^\s]+/i);
    if (m) return m[0].replace(/[.,;]+$/, "");
    m = low.match(
      /([a-z0-9][-a-z0-9]*)\s+точка\s+([a-z]{2,24})\b/i
    );
    if (m) return "https://" + m[1].toLowerCase() + "." + m[2].toLowerCase();
    m = low.match(
      /(?:сайт|ссылк[ауи]|домен|урл|url|проверь|check)\s*[:\s]?\s*([a-z0-9][-a-z0-9.]*\.[a-z]{2,24})/i
    );
    if (m) return m[1];
    m = low.match(
      /\b([a-z0-9][-a-z0-9]*\.(?:com|ru|kz|org|net|io|xyz|top|app|dev|info|biz|online|site))\b/i
    );
    if (m) return m[1];
    m = low.match(/\b([a-z0-9][-a-z0-9]*\.[a-z]{2,24})\b/i);
    if (m) return m[1];
    return null;
  }

  function resolveUrlFromVoicePhrase(transcript, onUrl, onFail) {
    var t = (transcript || "").trim();
    var direct = extractUrlFromSpeech(t);
    if (direct) {
      onUrl(direct);
      return;
    }
    voiceHint.hidden = false;
    voiceHint.textContent = "…";
    fetch("/api/guess_url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: t }),
    })
      .then(function (r) {
        return r.json();
      })
      .then(function (data) {
        if (data.ok && data.url) {
          onUrl(data.url);
          return;
        }
        if (onFail) onFail(t, data);
        else {
          dismissVoiceHint();
        }
      })
      .catch(function () {
        dismissVoiceHint();
      });
  }

  function voiceHintLong(msg, ms) {
    voiceHint.hidden = false;
    voiceHint.textContent = msg;
    clearTimeout(voiceHint._t);
    voiceHint._t = setTimeout(function () {
      voiceHint.hidden = true;
    }, ms || 12000);
  }

  function recordServerVoice() {
    if (voiceRecording) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      voiceHintLong("Микрофон недоступен в этом браузере. Введите URL вручную.", 12000);
      return;
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      voiceHintLong("Нужен доступ в интернет для распознавания речи.", 14000);
      return;
    }

    voiceRecording = true;
    if (voiceFab) voiceFab.classList.add("recording");
    voiceHint.hidden = false;
    voiceHint.textContent = "Запись…";

    navigator.mediaDevices
      .getUserMedia({ audio: true })
      .then(function (stream) {
        var mime = "";
        if (typeof MediaRecorder !== "undefined" && MediaRecorder.isTypeSupported) {
          if (MediaRecorder.isTypeSupported("audio/webm;codecs=opus")) mime = "audio/webm;codecs=opus";
          else if (MediaRecorder.isTypeSupported("audio/webm")) mime = "audio/webm";
          else if (MediaRecorder.isTypeSupported("audio/mp4")) mime = "audio/mp4";
        }
        var opts = mime ? { mimeType: mime } : {};
        var mr = new MediaRecorder(stream, opts);
        var chunks = [];
        mr.ondataavailable = function (e) {
          if (e.data && e.data.size) chunks.push(e.data);
        };
        mr.onstop = function () {
          stream.getTracks().forEach(function (t) {
            t.stop();
          });
          voiceRecording = false;
          if (voiceFab) voiceFab.classList.remove("recording");
          var blob = new Blob(chunks, { type: mr.mimeType || "audio/webm" });
          if (blob.size < 500) {
            voiceHint.textContent = "Повторите запись";
            return;
          }
          voiceHint.textContent = "…";
          var reader = new FileReader();
          reader.onloadend = function () {
            var dataUrl = reader.result || "";
            var comma = dataUrl.indexOf(",");
            var b64 = comma >= 0 ? dataUrl.slice(comma + 1) : "";
            fetch("/api/transcribe", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                audio_base64: b64,
                mime_type: (mr.mimeType || "audio/webm").split(";")[0],
              }),
            })
              .then(function (r) {
                return r.json();
              })
              .then(function (data) {
                if (!data.ok) {
                  recoverVoiceAfterTranscribeFail();
                  return;
                }
                var t = (data.text || "").trim();
                if (/^тишина$/i.test(t)) {
                  voiceHint.textContent = "Повторите";
                  return;
                }
                resolveUrlFromVoicePhrase(t, function (u) {
                  input.value = u;
                  showView("scan");
                  runAnalyze(u, { voice: true });
                });
              })
              .catch(function () {
                recoverVoiceAfterTranscribeFail();
              });
          };
          reader.readAsDataURL(blob);
        };

        try {
          mr.start(200);
        } catch (e1) {
          try {
            mr.start();
          } catch (e2) {
            voiceRecording = false;
            if (voiceFab) voiceFab.classList.remove("recording");
            voiceHint.textContent = "Не удалось начать запись.";
            stream.getTracks().forEach(function (t) {
              t.stop();
            });
            return;
          }
        }
        setTimeout(function () {
          if (mr.state === "recording") {
            try {
              mr.requestData();
            } catch (e) {}
          }
        }, 7800);
        setTimeout(function () {
          if (mr.state === "recording") {
            try {
              mr.requestData();
            } catch (e) {}
            mr.stop();
          }
        }, 8000);
      })
      .catch(function (err) {
        voiceRecording = false;
        if (voiceFab) voiceFab.classList.remove("recording");
        voiceHint.textContent = "Микрофон: " + (err && err.message ? err.message : "доступ запрещён");
      });
  }

  function runWebSpeechRecognition() {
    var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) {
      voiceHintLong("В этом браузере нет встроенного распознавания речи. Введите ссылку вручную или откройте страницу в другом браузере.", 14000);
      return;
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      voiceHintLong("Нет сети. Включите интернет или введите URL вручную.", 14000);
      return;
    }

    function runRecognition(lang, triedEn) {
      voiceHint.hidden = false;
        voiceHint.textContent = lang.indexOf("ru") === 0 ? "Слушаю…" : "Listening…";
      var rec = new SR();
      rec.lang = lang;
      rec.interimResults = false;
      rec.maxAlternatives = 1;
      rec.continuous = false;
      rec.onresult = function (ev) {
        var t = ev.results[0][0].transcript;
        resolveUrlFromVoicePhrase(t, function (u) {
          input.value = u;
          showView("scan");
          runAnalyze(u, { voice: true });
        });
      };
      rec.onerror = function (ev) {
        var code = ev.error || "unknown";
        if (code === "network" && !triedEn) {
          voiceHint.textContent = "Пробую английский режим…";
          setTimeout(function () {
            runRecognition("en-US", true);
          }, 400);
          return;
        }
        if (code === "network" && triedEn) {
          voiceHint.textContent =
            "Распознавание речи в браузере недоступно. Проверьте сеть или используйте ввод ссылки вручную.";
          return;
        }
        var map = {
          "not-allowed": "Разрешите микрофон в настройках сайта (значок замка).",
          "no-speech": "Речь не уловлена — повторите.",
          aborted: "Отменено.",
          "audio-capture": "Микрофон занят или не найден.",
          "service-not-allowed": "Распознавание отключено в системе.",
        };
        voiceHint.textContent = map[code] || "Ошибка: " + code;
      };
      rec.onend = function () {
        setTimeout(function () {
          if (
            voiceHint.textContent.indexOf("Слушаю") === 0 ||
            voiceHint.textContent.indexOf("Listening") === 0
          ) {
            voiceHint.hidden = true;
          }
        }, 6000);
      };
      try {
        rec.start();
      } catch (e) {
        voiceHint.textContent = "Подождите секунду и нажмите снова.";
      }
    }

    runRecognition("ru-RU", false);
  }

  function resolveVoiceMode(then) {
    if (window.__PG_SERVER_VOICE === true || window.__PG_SERVER_VOICE === false) {
      then(pgServerVoiceEnabled());
      return;
    }
    fetch("/api/voice_config")
      .then(function (r) {
        return r.json();
      })
      .then(function (cfg) {
        window.__PG_SERVER_VOICE = !!cfg.server_voice;
        then(window.__PG_SERVER_VOICE);
      })
      .catch(function () {
        then(false);
      });
  }

  if (voiceFab) {
    voiceFab.addEventListener("click", function () {
      if (voiceRecording) {
        voiceHint.textContent = "Идёт запись…";
        voiceHint.hidden = false;
        return;
      }
      resolveVoiceMode(function (useServerVoice) {
        if (useServerVoice) {
          recordServerVoice();
        } else {
          runWebSpeechRecognition();
        }
      });
    });
  }

  updateFavButton();
  showView("scan");
  refreshDashboard();
})();
