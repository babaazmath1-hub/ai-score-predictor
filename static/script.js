let chart;

async function predictScore() {
    const study = document.getElementById("study").value;
    const sleep = document.getElementById("sleep").value;
    const resultDiv = document.getElementById("result");

    if (!study || !sleep) {
        resultDiv.innerHTML = "⚠️ Enter values!";
        return;
    }

    resultDiv.innerHTML = "⏳ Predicting...";

    // 🔊 Sound
    const audio = new Audio("https://www.soundjay.com/buttons/sounds/button-3.mp3");
    audio.play();

    const response = await fetch("/predict", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({ study, sleep })
    });

    const data = await response.json();

    const score = data.prediction;

    resultDiv.innerHTML = `🎯 Score: ${score}`;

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