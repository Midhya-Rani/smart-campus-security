# ArgusEye-AI Smart Campus Security System

A university prototype that watches campus camera footage, detects people with AI,
checks whether they are allowed in that place at that time, and raises alerts for a
security guard to review.

It combines **Artificial Intelligence (YOLO + OpenCV)**, **Machine Learning (scikit-learn)**,
**Data Structures & Algorithms**, a **SQLite database** and a **Tkinter desktop GUI**.

---

## How it works

```
Video / webcam  ->  YOLO person detection  ->  Rule engine (location + time)
                ->  ML category  ->  Alert queues (FIFO + Priority)  ->  SQLite  ->  GUI
```

1. **Detection** - OpenCV reads the video frame by frame; a pre-trained YOLOv8 model finds every person.
   If YOLO is not available, OpenCV's HOG people detector is used as a fallback.
2. **Rules** - every location has an allowed time window (e.g. Computer Lab 08:00-20:00).
   People detected outside that window create an alert with a severity: Low, Medium or High.
3. **Machine Learning** - a Decision Tree labels each alert as *Routine*, *Suspicious* or *Intrusion*
   using the hour, the number of people and the severity.
4. **Alert queues** - every alert goes into a FIFO queue (arrival order) and a Priority Queue
   (most severe first).
5. **Storage** - alerts and rules are saved in SQLite, so nothing is lost after a restart.
6. **Response** - the guard reviews alerts and can plan the shortest route to the alert location.


---

## Features

| Tab | What it does |
|-----|--------------|
| Dashboard | Totals, pending and high-severity alerts, charts by location, hour and severity |
| Video Monitoring | Play a video file or webcam with live person detection; simulate a detection without a camera |
| Security Alerts | Pending alerts in priority order or arrival order; review alerts one by one |
| Campus Map | Campus as a graph; BFS and DFS traversal shown on the map |
| Route Planning | Shortest route with A* (distance) and BFS (fewest stops) |
| Event History | All events with search and filters; export to CSV |
| Security Rules | Add, edit and delete the allowed time window of each location |

<img width="1364" height="681" alt="image" src="https://github.com/user-attachments/assets/9c6ea620-7ade-4a22-972a-4b1d8d1f0886" />
<img width="1362" height="689" alt="image" src="https://github.com/user-attachments/assets/9e51bc93-6330-4782-872d-b261d27f5a24" />
<img width="1354" height="680" alt="image" src="https://github.com/user-attachments/assets/042cebb0-b7fc-4388-af38-0de3279b60d1" />
<img width="1362" height="678" alt="image" src="https://github.com/user-attachments/assets/2bbfd3f9-dff1-4c99-949f-202749d57027" />
<img width="1362" height="688" alt="image" src="https://github.com/user-attachments/assets/9363cae6-004f-4783-9977-ba8168818a7c" />



---

## Data Structures & Algorithms used

| Structure / Algorithm | Where it is used |
|---|---|
| Linked List | In-memory event history (latest events) |
| Queue (FIFO) | Alerts in arrival order |
| Priority Queue (binary heap) | Alerts with the highest severity first |
| Hash map (dict) | Fast lookup of a location's rule |
| Graph | Campus locations (nodes) and walking paths (weighted edges) |
| BFS / DFS | Traversal of the campus map; BFS also finds the route with fewest stops |
| A* search | Shortest walking distance, heuristic = straight-line distance |

---

## How to Run

1. Install **Python 3.11 or newer**.
2. Open a terminal in the project folder (the folder that contains `main.py`).
3. Install the libraries:
   ```
   python -m pip install -r requirements.txt
   ```
4. Start the app:
   ```
   python main.py            # desktop dashboard
   python main.py --demo     # text-only demo, no GUI or camera needed
   ```
5. Run the unit tests:
   ```
   python -m unittest discover -s tests -v
   ```

**First run:** the YOLO model file `yolov8n.pt` downloads automatically (internet needed).
The database file `campus_security.db` is created automatically.
Both files are ignored by Git.

On Ubuntu, Tkinter may need: `sudo apt install python3-tk`

---

## Project structure

| File | Purpose |
|------|---------|
| `main.py` | Entry point - starts the GUI or the text demo |
| `models.py` | `Alert` data model shared by all modules |
| `campus/dsa.py` | Linked List, Queue, Priority Queue, AlertManager |
| `campus/graph.py` | Campus graph, BFS, DFS, A* |
| `rules.py` | Rule engine (allowed locations and times) |
| `detector.py` | YOLO person detection with OpenCV |
| `classifier.py` | Decision Tree event classifier |
| `database.py` | SQLite storage and Pandas summaries |
| `gui.py` | Tkinter dashboard (7 tabs) |
| `tests/`, `test_rules_db.py` | Unit tests |
| `.github/workflows/` | Runs the tests automatically on GitHub |

## Troubleshooting

| Problem | Solution |
|---|---|
| `ModuleNotFoundError: No module named 'networkx'` (or another library) | Run `python -m pip install -r requirements.txt` |
| `ModuleNotFoundError: No module named 'campus...'` | Open the terminal in the folder that contains `main.py` |
| `can't open file ... main.py` | You are in the wrong folder - use `cd` to go into the project folder |
| Video does not open | Check the file is a real video (.mp4 / .avi), or use **Simulate detection** |
| YOLO model does not download | Check the internet connection; the app falls back to OpenCV's HOG detector |

---

## Team Members

| Member | Responsibility |
|--------|----------------|
| Sherbaz | Data structures (linked list, queue, priority queue) and graph algorithms (BFS, DFS, A*) |
| Muskan | YOLO person detection, rule engine, ML classifier |
| Midhya | SQLite database, data models, main application and dashboard |

---

## Responsible use

- No face recognition - the system only counts people.
- Detecting a person is **not** proof of wrongdoing; every alert must be reviewed by a human.
- Use only videos you are authorized to use.
- The ML classifier is trained on synthetic data and demonstrates the workflow only.
