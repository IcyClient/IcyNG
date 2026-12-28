package com.ali.icyng;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Shader;
import android.os.SystemClock;
import android.view.View;

/**
 * Original IcyNG connect control: one large power ring is the button.
 * Off = quiet blue-grey, connecting = rotating amber arc, connected =
 * teal ring with a soft pulse. No text inside the control; the status
 * pill under it carries the words.
 *
 * Animation is vsync-driven (postInvalidateOnAnimation) and advanced
 * by elapsed frame time, so rotation/pulse/progress move smoothly at
 * any refresh rate without wall-clock jumps. Nothing is allocated per
 * frame: paints, rects and the disc gradient are cached (the gradient
 * is rebuilt only when size or its colors change). animate=false
 * (reduced motion) draws one static, truthful frame and never loops.
 * Motion runs only while work is really running: the connecting arc
 * rotates while connecting, and the connected halo pulses briefly
 * when the connection lands, then the ring is static — no forever
 * redraw loop draining battery (Health.orbitAnimating).
 */
public class OrbitView extends View {
    public int state = 0; // 0 off, 1 connecting, 2 connected, 3 error
    public float progress = 0f;
    public boolean animate = true;
    private final Paint ring = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arc = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint disc = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint power = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Theme.Palette pal;
    private final float density;
    private final RectF oval = new RectF();
    private final RectF pOval = new RectF();

    // Cached disc gradient + the key it was built for.
    private LinearGradient discGradient;
    private int gradientW = -1, gradientH = -1;
    private int gradientFrom, gradientTo;

    // Elapsed-time animation state (advanced by frame dt, never read
    // straight off the wall clock, so pauses/state changes don't jump).
    private long lastFrameMs = 0;
    private float rotationDeg = -90f;          // connecting arc start
    private double dotAngle = -Math.PI / 2;    // orbiting dots
    private double pulsePhase = 0;             // connected halo
    private float shownProgress = 0f;
    private int lastState = -1;                // for the settle pulse
    private long stateSinceMs = 0;

    public OrbitView(Context c, Theme.Palette palette) {
        super(c);
        pal = palette;
        density = getResources().getDisplayMetrics().density;
        ring.setStyle(Paint.Style.STROKE);
        ring.setStrokeCap(Paint.Cap.ROUND);
        arc.setStyle(Paint.Style.STROKE);
        arc.setStrokeCap(Paint.Cap.ROUND);
        power.setStyle(Paint.Style.STROKE);
        power.setStrokeCap(Paint.Cap.ROUND);
        setContentDescription(c.getString(R.string.orbit_cd));
        setClickable(true);
        setFocusable(true);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
    }

    @Override
    protected void onMeasure(int w, int h) {
        // Owner: bigger connect control so home fills the page
        // with no empty gap above the floating tabs. Sized from
        // screen height (190-250dp); page still scrolls on small
        // screens, tabs are in flow and never covered.
        float heightDp = getResources().getDisplayMetrics().heightPixels
                / density;
        float wantDp = Math.max(110f, Math.min(250f, heightDp - 590f));
        int want = (int) (wantDp * density);
        int avail = Math.min(MeasureSpec.getSize(w) - getPaddingLeft() - getPaddingRight(),
                MeasureSpec.getSize(h) - getPaddingTop() - getPaddingBottom());
        int size = avail > 0 ? Math.max(48, Math.min(want, avail)) : want;
        setMeasuredDimension(size, size);
    }

    @Override protected void onDetachedFromWindow() { lastFrameMs = 0; super.onDetachedFromWindow(); }
    @Override public void setVisibility(int v) { if (v != VISIBLE) lastFrameMs = 0; super.setVisibility(v); }
    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float d = density;
        float cx = getWidth() / 2f, cy = getHeight() / 2f;
        float r = Math.max(1f, Math.min(cx, cy) - 18 * d);

        if (state < 0 || state > 3) state = 0;
        if (Float.isNaN(progress) || Float.isInfinite(progress)) progress = 0f;
        progress = Math.max(0f, Math.min(1f, progress));
        int stateColor = state == 2 ? pal.teal
                : state == 1 ? pal.amber
                : state == 3 ? pal.red : pal.primaryLight;

        // Advance motion by real elapsed time, clamped so returning
        // from a pause/background resumes smoothly instead of jumping.
        // Motion only while connecting, plus a short settle pulse
        // after connecting lands; connected then rests static.
        long nowMs = SystemClock.uptimeMillis();
        if (state != lastState) {
            lastState = state;
            stateSinceMs = nowMs;
            pulsePhase = 0;
        }
        boolean moving = Health.orbitAnimating(state, animate,
                nowMs - stateSinceMs);
        long dtMs = 0;
        if (moving) {
            long now = nowMs;
            if (lastFrameMs != 0) {
                dtMs = Math.max(0, Math.min(50, now - lastFrameMs));
            }
            lastFrameMs = now;
            if (state == 1) {
                rotationDeg += dtMs * 0.25f; // 250 deg/s, as before
                if (rotationDeg >= 360f) rotationDeg -= 360f;
                dotAngle += dtMs / 900.0;
                if (dotAngle >= Math.PI * 2) dotAngle -= Math.PI * 2;
                // Ease toward the real stage progress only; the time
                // constant keeps the feel identical at 60/90/120Hz and
                // shown progress never runs ahead of the real stage.
                float target = Math.max(0f, Math.min(1f, progress));
                float alpha = 1f - (float) Math.exp(-dtMs / 140.0);
                shownProgress += (target - shownProgress) * alpha;
            } else {
                // Two gentle pulses inside the short settle window,
                // then the halo rests (no forever animation).
                pulsePhase += dtMs / 190.0;
                if (pulsePhase >= Math.PI * 2) pulsePhase -= Math.PI * 2;
            }
        } else {
            lastFrameMs = 0; // re-entry starts from rest, no jump
            if (!animate && state == 1) {
                // Reduced motion: show the real progress, unanimated.
                shownProgress = Math.max(0f, Math.min(1f, progress));
            }
        }

        // Pressed/focused/disabled feedback (non-color too: ring width).
        if (isPressed() || isFocused() || !isEnabled()) {
            disc.setShader(null);
            disc.setColor(stateColor);
            disc.setAlpha(isEnabled() ? 36 : 16);
            canvas.drawCircle(cx, cy, r + 14 * d, disc);
            disc.setAlpha(255);
        }
        // Minute ticks around the ring: quiet detail, static cost only.
        disc.setShader(null); disc.setColor(pal.border); disc.setAlpha(160);
        for (int i = 0; i < 12; i++) {
            double a = i * Math.PI / 6;
            canvas.drawCircle(cx + (float) Math.cos(a) * (r + 9 * d),
                    cy + (float) Math.sin(a) * (r + 9 * d), 1.6f * d, disc);
        }
        disc.setAlpha(255);
        // Soft halo: brief pulse as the connection lands, then a
        // steady halo. Reduced motion is steady from the start.
        if (state == 2) {
            float pulse = moving
                    ? 0.5f + 0.5f * (float) Math.sin(pulsePhase) : 0.5f;
            disc.setShader(null);
            disc.setColor(pal.teal);
            disc.setAlpha(18 + (int) (22 * pulse));
            canvas.drawCircle(cx, cy, r + 10 * d, disc);
            disc.setAlpha(255);
        }

        // Outer track + state arc.
        ring.setStrokeWidth((isPressed() ? 9 : 7) * d);
        ring.setColor(pal.border);
        oval.set(cx - r, cy - r, cx + r, cy + r);
        canvas.drawOval(oval, ring);
        arc.setStrokeWidth(7 * d);
        arc.setColor(stateColor);
        if (state == 2 || state == 3) {
            canvas.drawArc(oval, -90, 360, false, arc);
        } else if (state == 1) {
            float start = animate ? rotationDeg : -90f;
            float sweep = 70f + 240f * shownProgress;
            canvas.drawArc(oval, start, sweep, false, arc);
        } else {
            canvas.drawArc(oval, -90, 42, false, arc);
        }

        // Orbiting dots while connecting (one clear motion).
        if (state == 1) {
            disc.setShader(null);
            disc.setColor(pal.amber);
            disc.setAlpha(255);
            for (int i = 0; i < 3; i++) {
                double ang = (animate ? dotAngle : -Math.PI / 2)
                        + i * (Math.PI * 2 / 3);
                canvas.drawCircle(cx + (float) Math.cos(ang) * r,
                        cy + (float) Math.sin(ang) * r, 4.5f * d, disc);
            }
        }

        // Inner disc with a blue-black gradient (cached; rebuilt only
        // when the view size or the state colors actually change).
        int from = state == 2 ? pal.primary : pal.surface2;
        int to = state == 3 ? pal.red : pal.surface;
        if (discGradient == null || gradientW != getWidth()
                || gradientH != getHeight()
                || gradientFrom != from || gradientTo != to) {
            discGradient = new LinearGradient(
                    cx - r, cy - r, cx + r, cy + r, from, to,
                    Shader.TileMode.CLAMP);
            gradientW = getWidth();
            gradientH = getHeight();
            gradientFrom = from;
            gradientTo = to;
        }
        disc.setColor(0xFFFFFFFF);
        disc.setAlpha(255);
        disc.setShader(discGradient);
        canvas.drawCircle(cx, cy, r * 0.72f, disc);
        disc.setShader(null);
        ring.setStrokeWidth(1.5f * d);
        ring.setColor(state == 0 ? pal.border : stateColor);
        canvas.drawCircle(cx, cy, r * 0.72f, ring);

        // Power symbol.
        float pr = r * 0.34f;
        power.setStrokeWidth(9 * d);
        power.setColor(state == 2 || state == 3 ? pal.onPrimary : stateColor);
        pOval.set(cx - pr, cy - pr + 6 * d, cx + pr, cy + pr + 6 * d);
        if (state == 3) {
            float xr = pr * 0.72f;
            canvas.drawLine(cx - xr, cy - xr, cx + xr, cy + xr, power);
            canvas.drawLine(cx + xr, cy - xr, cx - xr, cy + xr, power);
        } else {
            canvas.drawArc(pOval, -55, 290, false, power);
            canvas.drawLine(cx, cy - pr - 8 * d, cx, cy + 2 * d, power);
        }

        if (state == 0) shownProgress = 0f;
        // Vsync-synced frames only while connecting (rotation) or
        // during the short connected settle pulse; off/error/
        // settled-connected/reduced-motion stay static (battery).
        if (moving) postInvalidateOnAnimation();
    }
}
