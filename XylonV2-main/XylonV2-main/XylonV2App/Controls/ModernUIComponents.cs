using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace XylonV2App.Controls
{
    public enum ShieldStatusState
    {
        Protected,
        Scanning,
        ThreatAlert,
        Warning
    }

    public class PulsingShieldBox : Control
    {
        private Timer pulseTimer;
        private float pulseScale = 1.0f;
        private bool growing = true;
        private ShieldStatusState state = ShieldStatusState.Protected;

        public ShieldStatusState State
        {
            get { return state; }
            set
            {
                state = value;
                Invalidate();
            }
        }

        public PulsingShieldBox()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Size = new Size(110, 110);

            pulseTimer = new Timer();
            pulseTimer.Interval = 40; // ~25 FPS
            pulseTimer.Tick += (s, e) =>
            {
                if (growing)
                {
                    pulseScale += 0.015f;
                    if (pulseScale >= 1.15f) growing = false;
                }
                else
                {
                    pulseScale -= 0.015f;
                    if (pulseScale <= 0.95f) growing = true;
                }
                Invalidate();
            };
            pulseTimer.Start();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            Color glowColor;
            Color coreColor;
            string statusText;

            switch (state)
            {
                case ShieldStatusState.Scanning:
                    glowColor = Color.FromArgb(70, 0, 229, 255);
                    coreColor = Color.FromArgb(0, 229, 255);
                    statusText = "SCANNING";
                    break;
                case ShieldStatusState.ThreatAlert:
                    glowColor = Color.FromArgb(90, 255, 82, 82);
                    coreColor = Color.FromArgb(255, 82, 82);
                    statusText = "THREAT";
                    break;
                case ShieldStatusState.Warning:
                    glowColor = Color.FromArgb(80, 255, 179, 0);
                    coreColor = Color.FromArgb(255, 179, 0);
                    statusText = "WARNING";
                    break;
                default:
                    glowColor = Color.FromArgb(70, 0, 230, 118);
                    coreColor = Color.FromArgb(0, 230, 118);
                    statusText = "SECURE";
                    break;
            }

            int cx = Width / 2;
            int cy = Height / 2 - 8;
            int radius = (int)(32 * pulseScale);

            // Draw outer pulse glow ring
            using (var brush = new SolidBrush(glowColor))
            {
                g.FillEllipse(brush, cx - radius, cy - radius, radius * 2, radius * 2);
            }

            // Draw inner shield circle
            int innerRadius = 26;
            using (var brush = new SolidBrush(Color.FromArgb(26, 29, 46)))
            {
                g.FillEllipse(brush, cx - innerRadius, cy - innerRadius, innerRadius * 2, innerRadius * 2);
            }
            using (var pen = new Pen(coreColor, 2.5f))
            {
                g.DrawEllipse(pen, cx - innerRadius, cy - innerRadius, innerRadius * 2, innerRadius * 2);
            }

            // Draw Shield Graphic Icon
            Point[] shieldPoints = new Point[]
            {
                new Point(cx - 12, cy - 12),
                new Point(cx + 12, cy - 12),
                new Point(cx + 12, cy + 2),
                new Point(cx, cy + 14),
                new Point(cx - 12, cy + 2)
            };
            using (var brush = new SolidBrush(coreColor))
            {
                g.FillPolygon(brush, shieldPoints);
            }

            // Draw Checkmark or Exclamation in center of shield
            using (var pen = new Pen(Color.FromArgb(15, 17, 26), 2f))
            {
                if (state == ShieldStatusState.ThreatAlert)
                {
                    g.DrawLine(pen, cx, cy - 7, cx, cy + 2);
                    g.DrawLine(pen, cx, cy + 5, cx, cy + 7);
                }
                else
                {
                    g.DrawLine(pen, cx - 6, cy, cx - 1, cy + 5);
                    g.DrawLine(pen, cx - 1, cy + 5, cx + 7, cy - 4);
                }
            }

            // Draw Status Subtext below shield
            using (var font = new Font("Segoe UI", 7.5f, FontStyle.Bold))
            using (var textBrush = new SolidBrush(coreColor))
            {
                var sf = new StringFormat() { Alignment = StringAlignment.Center };
                g.DrawString(statusText, font, textBrush, cx, Height - 16, sf);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && pulseTimer != null)
            {
                pulseTimer.Stop();
                pulseTimer.Dispose();
                pulseTimer = null;
            }
            base.Dispose(disposing);
        }
    }

    public class AlertToastBanner : Panel
    {
        private Label lblTitle;
        private Label lblDesc;
        private Button btnAction;
        private Button btnDismiss;
        public Action OnActionClick { get; set; }

        public AlertToastBanner()
        {
            Height = 44;
            Dock = DockStyle.Top;
            Visible = false;
            BackColor = Color.FromArgb(40, 18, 24);

            lblTitle = new Label()
            {
                Text = "⚠️ INTRUSION DETECTED",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(255, 82, 82),
                Location = new Point(14, 5),
                AutoSize = true
            };
            Controls.Add(lblTitle);

            lblDesc = new Label()
            {
                Text = "Suspicious connection or file mutation flagged.",
                Font = new Font("Segoe UI", 7.5f),
                ForeColor = Color.FromArgb(200, 205, 220),
                Location = new Point(14, 22),
                AutoSize = true
            };
            Controls.Add(lblDesc);

            btnAction = new Button()
            {
                Text = "Inspect Threat",
                Size = new Size(110, 26),
                Location = new Point(Width - 210, 8),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                BackColor = Color.FromArgb(255, 82, 82),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnAction.FlatAppearance.BorderSize = 0;
            btnAction.Click += (s, e) =>
            {
                if (OnActionClick != null) OnActionClick();
            };
            Controls.Add(btnAction);

            btnDismiss = new Button()
            {
                Text = "Dismiss",
                Size = new Size(70, 26),
                Location = new Point(Width - 85, 8),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                BackColor = Color.FromArgb(35, 38, 55),
                ForeColor = Color.FromArgb(180, 185, 200),
                FlatStyle = FlatStyle.Flat
            };
            btnDismiss.FlatAppearance.BorderSize = 0;
            btnDismiss.Click += (s, e) => { this.Visible = false; };
            Controls.Add(btnDismiss);
        }

        public void ShowAlert(string title, string description, string actionText = "Inspect Threat", Action action = null)
        {
            lblTitle.Text = "⚠️ " + title;
            lblDesc.Text = description;
            btnAction.Text = actionText;
            OnActionClick = action;
            Visible = true;
            BringToFront();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var pen = new Pen(Color.FromArgb(255, 82, 82), 1.5f))
            {
                e.Graphics.DrawLine(pen, 0, Height - 1, Width, Height - 1);
            }
        }
    }

    public enum ScanRadarState
    {
        Idle,
        Scanning,
        Paused,
        Stopped,
        CompletedClean,
        CompletedThreats
    }

    public class ScanRadarControl : Control
    {
        private Timer animTimer;
        private float sweepAngle = 0f;
        private ScanRadarState radarState = ScanRadarState.Idle;
        private int filesCount = 0;
        private int threatsCount = 0;

        public ScanRadarState RadarState
        {
            get { return radarState; }
            set
            {
                radarState = value;
                Invalidate();
            }
        }

        public void SetMetrics(int files, int threats)
        {
            filesCount = files;
            threatsCount = threats;
            Invalidate();
        }

        public ScanRadarControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Size = new Size(106, 106);

            animTimer = new Timer { Interval = 35 };
            animTimer.Tick += (s, e) =>
            {
                if (radarState == ScanRadarState.Scanning)
                {
                    sweepAngle = (sweepAngle + 7f) % 360f;
                    Invalidate();
                }
            };
            animTimer.Start();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            Color accent;
            string label;
            switch (radarState)
            {
                case ScanRadarState.Scanning:
                    accent = threatsCount > 0 ? Color.FromArgb(255, 160, 0) : Color.FromArgb(0, 229, 255);
                    label = "SCAN";
                    break;
                case ScanRadarState.Paused:
                    accent = Color.FromArgb(255, 193, 7);
                    label = "PAUSED";
                    break;
                case ScanRadarState.Stopped:
                    accent = Color.FromArgb(170, 175, 190);
                    label = "STOPPED";
                    break;
                case ScanRadarState.CompletedThreats:
                    accent = Color.FromArgb(255, 82, 82);
                    label = "THREAT";
                    break;
                case ScanRadarState.CompletedClean:
                    accent = Color.FromArgb(0, 230, 118);
                    label = "CLEAN";
                    break;
                default:
                    accent = Color.FromArgb(90, 110, 145);
                    label = "READY";
                    break;
            }

            int pad = 8;
            int dia = Math.Min(Width, Height) - pad * 2;
            var rect = new Rectangle((Width - dia) / 2, (Height - dia) / 2, dia, dia);
            int cx = Width / 2;
            int cy = Height / 2;

            // Inner circle background
            using (var bgBrush = new SolidBrush(Color.FromArgb(18, 22, 34)))
                g.FillEllipse(bgBrush, rect);

            // Outer ring track
            using (var trackPen = new Pen(Color.FromArgb(40, 48, 70), 5f))
                g.DrawEllipse(trackPen, rect);

            if (radarState == ScanRadarState.Scanning)
            {
                // Animated sweeping arc + radar sector
                using (var sectorBrush = new SolidBrush(Color.FromArgb(40, accent.R, accent.G, accent.B)))
                    g.FillPie(sectorBrush, rect, sweepAngle - 55f, 55f);

                using (var arcPen = new Pen(accent, 5f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                    g.DrawArc(arcPen, rect, sweepAngle - 85f, 85f);
            }
            else if (radarState == ScanRadarState.CompletedClean || radarState == ScanRadarState.CompletedThreats)
            {
                using (var fullPen = new Pen(accent, 5f))
                    g.DrawEllipse(fullPen, rect);
            }
            else if (radarState == ScanRadarState.Paused)
            {
                using (var dashPen = new Pen(accent, 4f) { DashStyle = DashStyle.Dash })
                    g.DrawEllipse(dashPen, rect);
            }

            // Center text
            using (var fNum = new Font("Segoe UI", 11f, FontStyle.Bold))
            using (var fLbl = new Font("Segoe UI", 6.5f, FontStyle.Bold))
            using (var bAccent = new SolidBrush(accent))
            using (var bText = new SolidBrush(Color.White))
            {
                var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
                string topText = (radarState == ScanRadarState.Idle) ? "0" : filesCount.ToString();
                if (filesCount >= 10000) topText = (filesCount / 1000.0).ToString("0.0") + "k";
                g.DrawString(topText, fNum, bText, cx, cy - 8, sf);
                g.DrawString(label, fLbl, bAccent, cx, cy + 12, sf);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && animTimer != null)
            {
                animTimer.Stop();
                animTimer.Dispose();
                animTimer = null;
            }
            base.Dispose(disposing);
        }
    }

    public class ModernProgressBar : Control
    {
        private int val = 0;
        private int maximum = 100;
        private ProgressBarStyle style = ProgressBarStyle.Blocks;
        private int marqueeSpeed = 25;
        private float marqueePos = 0f;
        private Timer marqueeTimer;
        private Color barColor = Color.FromArgb(0, 229, 255);

        public int Value
        {
            get { return val; }
            set
            {
                val = Math.Max(0, Math.Min(maximum, value));
                Invalidate();
            }
        }

        public int Maximum
        {
            get { return maximum; }
            set { maximum = Math.Max(1, value); Invalidate(); }
        }

        public ProgressBarStyle Style
        {
            get { return style; }
            set
            {
                style = value;
                if (marqueeTimer != null)
                {
                    if (style == ProgressBarStyle.Marquee) marqueeTimer.Start();
                    else marqueeTimer.Stop();
                }
                Invalidate();
            }
        }

        public int MarqueeAnimationSpeed
        {
            get { return marqueeSpeed; }
            set { marqueeSpeed = Math.Max(1, value); }
        }

        public Color BarColor
        {
            get { return barColor; }
            set { barColor = value; Invalidate(); }
        }

        public ModernProgressBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Height = 12;
            BackColor = Color.FromArgb(24, 29, 44);

            marqueeTimer = new Timer { Interval = 25 };
            marqueeTimer.Tick += (s, e) =>
            {
                if (style == ProgressBarStyle.Marquee && Width > 0)
                {
                    marqueePos += 0.022f;
                    if (marqueePos > 1.35f) marqueePos = -0.35f;
                    Invalidate();
                }
            };
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            var trackRect = new Rectangle(0, 0, Math.Max(1, Width - 1), Math.Max(1, Height - 1));
            using (var trackBrush = new SolidBrush(Color.FromArgb(24, 29, 44)))
                g.FillRectangle(trackBrush, 0, 0, Width, Height);

            using (var borderPen = new Pen(Color.FromArgb(44, 52, 76), 1f))
                g.DrawRectangle(borderPen, trackRect);

            if (style == ProgressBarStyle.Marquee)
            {
                int segW = Math.Max(40, (int)(Width * 0.28f));
                int x = (int)(marqueePos * Width);
                var segRect = new Rectangle(x, 1, segW, Math.Max(1, Height - 2));
                using (var lgb = new LinearGradientBrush(segRect, Color.FromArgb(40, barColor), barColor, LinearGradientMode.Horizontal))
                    g.FillRectangle(lgb, segRect);
            }
            else if (val > 0)
            {
                int fillW = (int)((Width - 2) * (val / (float)maximum));
                if (fillW > 0)
                {
                    var fillRect = new Rectangle(1, 1, fillW, Math.Max(1, Height - 2));
                    using (var b = new SolidBrush(barColor))
                        g.FillRectangle(b, fillRect);
                }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && marqueeTimer != null)
            {
                marqueeTimer.Stop();
                marqueeTimer.Dispose();
                marqueeTimer = null;
            }
            base.Dispose(disposing);
        }
    }
}
