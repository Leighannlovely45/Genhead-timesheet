# Genhead Time Tracker — v2.3

Tracks the time you spend inside GenSuite client sub-accounts and on client websites your
Admin has mapped, and adds it to your Genhead timesheet automatically. Time on other sites
goes to your private Unassigned tray for you to assign.

## Install (2 minutes)

1. Unzip `genhead-time-tracker-v2.2.zip` into a folder you'll keep, e.g. `Documents\Genhead Time Tracker`.
   Don't delete this folder later — Chrome runs the tracker from it.
2. In Chrome go to `chrome://extensions` and turn on **Developer mode** (top right).
3. If you see an older **Genhead Time Tracker**, click **Remove** on it.
4. Click **Load unpacked** and pick the folder from step 1.
5. Click the puzzle-piece icon in Chrome's toolbar and **pin** Genhead Time Tracker.
6. Click the tracker icon and sign in with your **Genhead email and timesheet password**
   (the same password you use at timesheet.genhead.com).

## The timer (new in 2.2)

- Open the tracker and pick a **client**, optionally a **task** and a short **note**, then **Start timer**.
  It runs on any tab or app — calls, Meta Ads, Docs, your second computer — not just GenSuite.
- It's the same timer as the **⏱** button on the timesheet page. Start it in one place and
  stop it in another, even from your phone. There's only ever one running, so nothing double-counts.
- **Stop** adds the time to your timesheet: one line per client + task + day, with your notes.
  **Switch** saves what ran so far and starts timing something else. **Discard** stops without adding.
- While the timer runs, automatic GenSuite tracking pauses (so the same minutes aren't counted twice).
- **Away from the computer?** If there's no typing or clicking for 10 minutes (Admins can change this),
  a window asks when you're back: **keep** the time, **discard** it, or **move** it to something else.
- A timer that ran over 12 hours asks before adding, in case it was left on by mistake.

## Automatic tracking

- Open any client sub-account in GenSuite (`app.genhead.com` or `app.gohighlevel.com`) and
  the timer starts. Genhead's own agency account isn't counted.
- It pauses when you've been inactive for 2 minutes, your computer is locked or asleep,
  or Chrome isn't the window you're using.
- Time is saved to your timesheet every 30 seconds, under that client.
- **Working on a specific task?** Open the tracker and pick it under *Working on*. Your time
  then goes to that task — on your timesheet and on the task's progress bar.
- The popup shows today's lines on your timesheet. Add notes/deliverables in the timesheet.
- **Sessions:** if you've been away 1 hour or more (idle, locked, asleep, signed out, or
  outside client accounts), coming back starts a **new session** — its own timesheet line
  labeled with its start time — and the task choice resets so it isn't assumed. Signing in
  also starts a new session. Shorter breaks continue the same line.

## Website rules and the Unassigned tray (new in 2.3)

- **Website rules:** an Admin maps sites to clients in the timesheet's **Clients** tab, for
  example a Meta ad account (`business.facebook.com` + `act=123456`), a store's `wp-admin`,
  or a Google Drive folder. Time on a matching page counts for that client, the same way
  GenSuite sub-accounts do. The tracker picks up new rules within 10 minutes.
- **Unassigned tray:** time on any other website is kept as *site, page title and minutes*
  in your tray. Only you see it, and nothing reaches your timesheet until you assign it.
  On your timesheet, open **Today's activity**, pick a client (and task) for each item, and
  click **Add**, or **Dismiss** what wasn't work. The popup shows how much is unassigned today.
- Browser pages (new tab, settings) and the timesheet itself are never tracked.

## Time blocks

Every stretch of tracked time is also saved with its start and end, plus which computer it
came from (shown as e.g. *Chrome on Mac (ab12)*). **Today's activity → Timeline** shows your
day block by block and warns when the same minutes were counted twice, for example on two
computers. Your timesheet hours work the same as before.

## Badge on the icon

| Badge | Meaning |
| --- | --- |
| green ● | Tracking automatically for a client |
| grey ● | Tracking to your Unassigned tray (site not matched to a client) |
| none | Paused |
| orange ! | Signed out — open the tracker and sign in |
| red ! | Something needs attention (e.g. timesheet already submitted) — open the tracker |

## Good to know

- **"Sub-account isn't linked to a client"**: your time is still saved. An Admin or HR person
  can link it in one click from the tracker; the time then moves to that client.
- **"Client shows up as its account ID"**: some clients were created with their GenSuite ID
  as the name. Admin/HR can rename them right from the tracker; everyone else should let them know.
- **Submitted timesheet**: new time can't be added to a submitted or approved period. Ask your
  reviewer to return it.
- Tracker lines update live during the day. You can change a tracker line's hours on your
  timesheet at any time: your change is kept, and new tracked time is added on top of it.
- Saving your timesheet never removes tracker lines you didn't delete yourself.
- Signed in for 14 days, then it asks again. No time is lost while signed out on this computer.
