// While a scan runs, ask the server for progress and show it. No framework needed.
const box = document.getElementById("job");

async function poll() {
  let job;
  try {
    job = await (await fetch("/job")).json();
  } catch {
    box.textContent = "Lost contact with the app. Is it still running?";
    return;
  }
  if (job.status === "running") {
    box.textContent = `Scanning ${job.target}: ${job.step}`;
    setTimeout(poll, 1500);
  } else if (job.status === "done" && job.scan_id) {
    location.href = `/scans/${job.scan_id}`;
  } else {
    location.reload();
  }
}

if (box && box.dataset.running === "yes") poll();
