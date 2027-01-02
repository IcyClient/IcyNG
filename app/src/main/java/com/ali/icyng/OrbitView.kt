package com.ali.icyng

import android.content.Context
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Shader
import android.os.SystemClock
import android.view.View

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
open class OrbitView : View {
    @JvmField var state: Int = 0
    // 0 off, 1 connecting, 2 connected, 3 error
    @JvmField var progress: Float = 0f
    @JvmField var animate: Boolean = true
    @JvmField var transferring: Boolean = false
    @JvmField var trafficDir: Int = 0
    // 0 idle 1 up 2 down 3 both
    private val ring: Paint? = Paint(Paint.ANTI_ALIAS_FLAG)
    private val arc: Paint? = Paint(Paint.ANTI_ALIAS_FLAG)
    private val disc: Paint? = Paint(Paint.ANTI_ALIAS_FLAG)
    private val power: Paint? = Paint(Paint.ANTI_ALIAS_FLAG)
    private var pal: Theme.Palette? = null
    private var density: Float = 0f
    private val oval: RectF? = RectF()
    private val pOval: RectF? = RectF()
    // Cached disc gradient + the key it was built for.
    private var discGradient: LinearGradient? = null
    private var gradientW: Int = -(1)
    private var gradientH: Int = -(1)
    private var gradientFrom: Int = 0
    private var gradientTo: Int = 0
    // Elapsed-time animation state (advanced by frame dt, never read
    // straight off the wall clock, so pauses/state changes don't jump).
    private var lastFrameMs: Long = (0).toLong()
    private var rotationDeg: Float = -(90f)
    // connecting arc start
    private var dotAngle: Double = ((-(Math.PI) / 2)).toDouble()
    // orbiting dots
    private var pulsePhase: Double = (0).toDouble()
    // connected halo
    private var shownProgress: Float = 0f
    private var lastState: Int = -(1)
    // for the settle pulse
    private var stateSinceMs: Long = (0).toLong()
    constructor(c: Context?, palette: Theme.Palette?) : super(c) {
        pal = palette
        density = ((getResources())!!.getDisplayMetrics())!!.density
        (ring)!!.setStyle(Paint.Style.STROKE)
        (ring)!!.setStrokeCap(Paint.Cap.ROUND)
        (arc)!!.setStyle(Paint.Style.STROKE)
        (arc)!!.setStrokeCap(Paint.Cap.ROUND)
        (power)!!.setStyle(Paint.Style.STROKE)
        (power)!!.setStrokeCap(Paint.Cap.ROUND)
        setContentDescription((c)!!.getString(R.string.orbit_cd))
        setClickable(true)
        setFocusable(true)
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES)
    }
    protected override fun onMeasure(w: Int,  h: Int) {
        // Owner: bigger connect control so home fills the page
        // with no empty gap above the floating tabs. Sized from
        // screen height (190-250dp); page still scrolls on small
        // screens, tabs are in flow and never covered.
        var heightDp: Float = (((getResources())!!.getDisplayMetrics())!!.heightPixels / density)
        var wantDp: Float = Math.max(110f, Math.min(250f, (heightDp - 590f)))
        var want: Int = ((wantDp * density)).toInt()
        var avail: Int = Math.min(((MeasureSpec.getSize(w) - getPaddingLeft()) - getPaddingRight()), ((MeasureSpec.getSize(h) - getPaddingTop()) - getPaddingBottom()))
        // Minimum is 48dp, not 48px (batch11-21), and an
        // EXACTLY/AT_MOST spec is never exceeded.
        var minPx: Int = (48 * density).toInt()
        var size: Int = (if ((avail > 0)) Math.min(avail, Math.max(minPx, Math.min(want, avail))) else Math.max(minPx, want))
        if (MeasureSpec.getMode(w) == MeasureSpec.EXACTLY) {
            size = Math.min(size, MeasureSpec.getSize(w))
        }
        if (MeasureSpec.getMode(h) == MeasureSpec.EXACTLY) {
            size = Math.min(size, MeasureSpec.getSize(h))
        }
        setMeasuredDimension(size, size)
    }
    protected override fun onDetachedFromWindow() {
        lastFrameMs = (0).toLong()
        super.onDetachedFromWindow()
    }
    override fun setVisibility(v: Int) {
        if ((v != VISIBLE)) {
            lastFrameMs = (0).toLong()
        }
        super.setVisibility(v)
    }
    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        var d: Float = density
        var cx: Float = (getWidth() / 2f)
        var cy: Float = (getHeight() / 2f)
        var r: Float = Math.max(1f, (Math.min(cx, cy) - (18 * d)))
        if (((state < 0) || (state > 3))) {
            state = 0
        }
        if ((java.lang.Float.isNaN(progress) || java.lang.Float.isInfinite(progress))) {
            progress = 0f
        }
        progress = Math.max(0f, Math.min(1f, progress))
        var stateColor: Int = (if ((state == 2)) (pal)!!.teal else (if ((state == 1)) (pal)!!.amber else (if ((state == 3)) (pal)!!.red else (pal)!!.primaryLight)))
        // Advance motion by real elapsed time, clamped so returning
        // from a pause/background resumes smoothly instead of jumping.
        // Motion only while connecting, plus a short settle pulse
        // after connecting lands; connected then rests static.
        var nowMs: Long = SystemClock.uptimeMillis()
        if ((pal == null)) {
            pal = Theme.palette(false)
        }
        if ((state != lastState)) {
            // Progress from a failed attempt must not leak
            // into the next one (batch11-20).
            if (state == 1 || state == 3) shownProgress = 0f
            lastState = state
            stateSinceMs = nowMs
            pulsePhase = (0).toDouble()
        }
        var moving: Boolean = (Health.orbitAnimating(state, animate, (nowMs - stateSinceMs)) || ((transferring && animate) && (state == 2)))
        var dtMs: Long = (0).toLong()
        if (moving) {
            var now: Long = nowMs
            if ((lastFrameMs != (0).toLong())) {
                dtMs = Math.max((0).toLong(), Math.min((50).toLong(), (now - lastFrameMs)))
            }
            lastFrameMs = now
            if ((transferring && (state == 2))) {
                // Direction is visible (batch3-1): upload
                // orbits one way, download the other, both
                // faster with two dots below.
                var dirSign: Double = if (trafficDir == 2) -1.0 else 1.0
                var dirSpeed: Double = if (trafficDir == 3) 450.0 else 700.0
                dotAngle = (dotAngle + (dirSign * dtMs / dirSpeed))
                // yellow dot orbits
                if ((dotAngle >= ((Math.PI * 2)).toDouble())) {
                    dotAngle = (dotAngle - ((Math.PI * 2)).toDouble())
                }
            }
            if ((state == 1)) {
                rotationDeg = (rotationDeg + (dtMs * 0.25f))
                // 250 deg/s, as before
                if ((rotationDeg >= 360f)) {
                    rotationDeg = (rotationDeg - 360f)
                }
                dotAngle = (dotAngle + (dtMs / 900.0))
                if ((dotAngle >= ((Math.PI * 2)).toDouble())) {
                    dotAngle = (dotAngle - ((Math.PI * 2)).toDouble())
                }
                // Ease toward the real stage progress only; the time
                // constant keeps the feel identical at 60/90/120Hz and
                // shown progress never runs ahead of the real stage.
                var target: Float = Math.max(0f, Math.min(1f, progress))
                var alpha: Float = (1f - (((Math.exp((-(dtMs) / 140.0))) as Number?)!!).toFloat())
                shownProgress = (shownProgress + (((target - shownProgress)) * alpha))
            } else {
                // Two gentle pulses inside the short settle window,
                // then the halo rests (no forever animation).
                pulsePhase = (pulsePhase + (dtMs / 190.0))
                if ((pulsePhase >= ((Math.PI * 2)).toDouble())) {
                    pulsePhase = (pulsePhase - ((Math.PI * 2)).toDouble())
                }
            }
        } else {
            lastFrameMs = (0).toLong()
            // re-entry starts from rest, no jump
            if ((!(animate) && (state == 1))) {
                // Reduced motion: show the real progress, unanimated.
                shownProgress = Math.max(0f, Math.min(1f, progress))
            }
        }
        // Pressed/focused/disabled feedback (non-color too: ring width).
        if (((isPressed() || isFocused()) || !(isEnabled()))) {
            (disc)!!.setShader(null)
            (disc)!!.setColor(stateColor)
            (disc)!!.setAlpha((if (isEnabled()) 36 else 16))
            (canvas)!!.drawCircle(cx, cy, (r + (14 * d)), disc)
            (disc)!!.setAlpha(255)
        }
        // Minute ticks around the ring: quiet detail, static cost only.
        (disc)!!.setShader(null)
        (disc)!!.setColor((pal)!!.border)
        (disc)!!.setAlpha(160)
        var i____loop1: Int = 0
        __loop1@ while ((i____loop1 < 12)) {
            var a: Double = (((i____loop1 * Math.PI) / 6)).toDouble()
            (canvas)!!.drawCircle((cx + ((((Math.cos(a)) as Number?)!!).toFloat() * ((r + (9 * d))))), (cy + ((((Math.sin(a)) as Number?)!!).toFloat() * ((r + (9 * d))))), (1.6f * d), disc)
            i____loop1++
        }
        (disc)!!.setAlpha(255)
        // Soft halo: brief pulse as the connection lands, then a
        // steady halo. Reduced motion is steady from the start.
        if ((state == 2)) {
            var pulse: Float = (if (moving) (0.5f + (0.5f * (((Math.sin(pulsePhase)) as Number?)!!).toFloat())) else 0.5f)
            (disc)!!.setShader(null)
            (disc)!!.setColor((pal)!!.teal)
            (disc)!!.setAlpha((18 + ((22 * pulse)).toInt()))
            (canvas)!!.drawCircle(cx, cy, (r + (10 * d)), disc)
            (disc)!!.setAlpha(255)
        }
        // Home connect button states (icyng-icon-approved, v2.91):
        // disconnected = grey off artwork, connecting = blue/teal
        // + amber rotating arc, connected = blue/teal + teal halo.
        var off: Boolean = ((state == 0) || (state == 3))
        (oval)!!.`set`((cx - r), (cy - r), ((cx + r))!!, (cy + r))
        (ring)!!.setStrokeWidth((((if (isPressed()) 9 else 7)) * d))
        (ring)!!.setColor((if (off) (0xFF94A3B8).toInt() else (0xFF3B82F6).toInt()))
        (canvas)!!.drawArc((oval)!!, (180).toFloat(), (180).toFloat(), false, ring)
        (ring)!!.setColor((if (off) (0xFF64748B).toInt() else (0xFF14B8A6).toInt()))
        (canvas)!!.drawArc((oval)!!, (0).toFloat(), (180).toFloat(), false, ring)
        if ((state == 1)) {
            (arc)!!.setStrokeWidth((7 * d))
            (arc)!!.setColor((pal)!!.amber)
            var start: Float = (if (animate) rotationDeg else -(90f))
            var sweep: Float = (70f + (240f * shownProgress))
            (canvas)!!.drawArc((oval)!!, start, sweep, false, arc)
            (disc)!!.setShader(null)
            (disc)!!.setColor((pal)!!.amber)
            (disc)!!.setAlpha(255)
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 3)) {
                var ang: Double = (((if (animate) dotAngle else ((-(Math.PI) / 2)).toDouble())) + (i____loop2 * (((Math.PI * 2) / 3))))
                (canvas)!!.drawCircle((cx + ((((Math.cos(ang)) as Number?)!!).toFloat() * r)), (cy + ((((Math.sin(ang)) as Number?)!!).toFloat() * r)), (4.5f * d), disc)
                i____loop2++
            }
        }
        if ((state == 3)) {
            (arc)!!.setStrokeWidth((3 * d))
            (arc)!!.setColor((pal)!!.red)
            var halo: RectF? = RectF(((cx - r) - (6 * d)), ((cy - r) - (6 * d)), ((cx + r) + (6 * d)), ((cy + r) + (6 * d)))
            (canvas)!!.drawArc((halo)!!, (-(90)).toFloat(), (360).toFloat(), false, arc)
        }
        // Yellow dot: fixed on top when idle; rotates around
        // the ring only while data really transfers (v2.91).
        var dotX: Float = cx
        var dotY: Float = (cy - r)
        if ((transferring && (state == 2))) {
            var ang: Double = (if (animate) dotAngle else ((-(Math.PI) / 2)).toDouble())
            dotX = (cx + ((((Math.cos(ang)) as Number?)!!).toFloat() * r))
            dotY = (cy + ((((Math.sin(ang)) as Number?)!!).toFloat() * r))
        }
        (disc)!!.setShader(null)
        (disc)!!.setAlpha(255)
        (disc)!!.setColor((0xFF14223F).toInt())
        (canvas)!!.drawCircle(dotX, dotY, (8 * d), disc)
        (disc)!!.setColor((if (off) (0xFF94A3B8).toInt()
            else if (trafficDir == 1) (0xFF14B8A6).toInt()
            else if (trafficDir == 2) (0xFF3B82F6).toInt()
            else (0xFFF59E0B).toInt()))
        (canvas)!!.drawCircle(dotX, dotY, (6 * d), disc)
        if ((transferring && (state == 2) && trafficDir == 3)) {
            var ang2: Double = (if (animate) dotAngle + Math.PI else Math.PI / 2)
            var dot2X: Float = (cx + ((((Math.cos(ang2)) as Number?)!!).toFloat() * r))
            var dot2Y: Float = (cy + ((((Math.sin(ang2)) as Number?)!!).toFloat() * r))
            (disc)!!.setColor((0xFF14223F).toInt())
            (canvas)!!.drawCircle(dot2X, dot2Y, (8 * d), disc)
            (disc)!!.setColor((0xFF3B82F6).toInt())
            (canvas)!!.drawCircle(dot2X, dot2Y, (6 * d), disc)
        }
        // Inner disc: grey when disconnected, blue otherwise.
        var from: Int = (if (off) (0xFF334155).toInt() else (0xFF2B5BD7).toInt())
        var to: Int = (if (off) (0xFF1E293B).toInt() else (0xFF1D3A7A).toInt())
        if ((((((discGradient == null) || (gradientW != getWidth())) || (gradientH != getHeight())) || (gradientFrom != from)) || (gradientTo != to))) {
            discGradient = LinearGradient((cx - r), (cy - r), (cx + r), (cy + r), from, to, Shader.TileMode.CLAMP)
            gradientW = getWidth()
            gradientH = getHeight()
            gradientFrom = from
            gradientTo = to
        }
        (disc)!!.setColor((0xFFFFFFFF).toInt())
        (disc)!!.setAlpha(255)
        (disc)!!.setShader(discGradient)
        (canvas)!!.drawCircle(cx, cy, (r * 0.78f), disc)
        (disc)!!.setShader(null)
        (ring)!!.setStrokeWidth((1.5f * d))
        (ring)!!.setColor((if (off) (0xFF64748B).toInt() else (0xFF5EEAD4).toInt()))
        (canvas)!!.drawCircle(cx, cy, (r * 0.78f), ring)
        // White power-Y.
        var pr: Float = (r * 0.38f)
        (power)!!.setStrokeWidth((9 * d))
        (power)!!.setColor((0xFFFFFFFF).toInt())
        (pOval)!!.`set`((cx - pr), ((cy - pr) + (8 * d)), ((cx + pr))!!, ((cy + pr) + (8 * d)))
        (canvas)!!.drawArc((pOval)!!, (-(55)).toFloat(), (290).toFloat(), false, power)
        (canvas)!!.drawLine(cx, ((cy - pr) - (6 * d)), cx, (cy + (6 * d)), power)
        (canvas)!!.drawLine((cx - (10 * d)), ((cy - pr) - (12 * d)), cx, ((cy - pr) - (2 * d)), power)
        (canvas)!!.drawLine((cx + (10 * d)), ((cy - pr) - (12 * d)), cx, ((cy - pr) - (2 * d)), power)
        if ((state == 0)) {
            shownProgress = 0f
        }
        // Vsync-synced frames only while connecting (rotation) or
        // during the short connected settle pulse; off/error/
        // settled-connected/reduced-motion stay static (battery).
        if (moving) {
            postInvalidateOnAnimation()
        }
    }
}
