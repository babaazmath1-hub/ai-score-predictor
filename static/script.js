let chart;

async function predictScore() {
    const study = document.getElementById("study").value;
    const sleep = document.getElementById("sleep").value;
    const resultDiv = document.getElementById("result");
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

    if (!study || !sleep) {
        resultDiv.textContent = "⚠️ Enter values!";
        return;
    }

    resultDiv.textContent = "⏳ Predicting...";

    // 🔊 Sound
    const audio = new Audio("https://www.soundjay.com/buttons/sounds/button-3.mp3");
    audio.play().catch(() => {});

    let response;
    let data = {};
    try {
        response = await fetch("/predict", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrfToken
            },
            body: JSON.stringify({ study, sleep })
        });
        data = await response.json();
    } catch (err) {
        resultDiv.textContent = "⚠️ Unable to reach prediction service.";
        return;
    }

    if (!response.ok) {
        resultDiv.textContent = `⚠️ ${data.error || "Invalid input."}`;
        return;
    }

    const score = data.prediction;

    resultDiv.textContent = `🎯 Score: ${score}`;

    // 📊 Chart
    const ctx = document.getElementById("chart").getContext("2d");

    if (chart) chart.destroy();

    chart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ["Your Score"],
            datasets: [{
                label: "Prediction",
                data: [score]
            }]
        }
    });
}

// 🌙 Dark mode toggle
function toggleDarkMode() {
    document.body.classList.toggle("dark");
}
