use egui::{pos2, Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Ui, Vec2};

/// Allocates a square slot in the current `Ui` for painting a crisp vector icon.
pub fn icon_slot(ui: &mut Ui, size: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    rect
}

/// Custom vector Aegis Shield emblem with glowing cyan frame and emerald checkmark core.
pub fn draw_aegis_shield(painter: &Painter, rect: Rect, primary: Color32, accent: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;

    let outer = vec![
        pos2(x + w * 0.50, y + h * 0.06),
        pos2(x + w * 0.88, y + h * 0.20),
        pos2(x + w * 0.84, y + h * 0.57),
        pos2(x + w * 0.50, y + h * 0.94),
        pos2(x + w * 0.16, y + h * 0.57),
        pos2(x + w * 0.12, y + h * 0.20),
    ];

    let fill = Color32::from_rgba_unmultiplied(primary.r(), primary.g(), primary.b(), 32);
    painter.add(Shape::convex_polygon(
        outer,
        fill,
        Stroke::new((w * 0.085).max(1.5), primary),
    ));

    // Inner security checkmark stroke
    let p1 = pos2(x + w * 0.31, y + h * 0.50);
    let p2 = pos2(x + w * 0.45, y + h * 0.65);
    let p3 = pos2(x + w * 0.70, y + h * 0.36);
    let check_stroke = Stroke::new((w * 0.09).max(1.6), accent);
    painter.line_segment([p1, p2], check_stroke);
    painter.line_segment([p2, p3], check_stroke);
}

/// Vector padlock icon representing DPAPI + AES-256-GCM encryption.
pub fn draw_lock_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.4), color);

    // Shackle arch
    let left_x = x + w * 0.32;
    let right_x = x + w * 0.68;
    let top_y = y + h * 0.16;
    let mid_y = y + h * 0.46;
    painter.line_segment(
        [pos2(left_x, mid_y), pos2(left_x, top_y + h * 0.12)],
        stroke,
    );
    painter.line_segment(
        [pos2(right_x, mid_y), pos2(right_x, top_y + h * 0.12)],
        stroke,
    );
    painter.line_segment(
        [pos2(left_x, top_y + h * 0.12), pos2(x + w * 0.42, top_y)],
        stroke,
    );
    painter.line_segment(
        [pos2(x + w * 0.42, top_y), pos2(x + w * 0.58, top_y)],
        stroke,
    );
    painter.line_segment(
        [pos2(x + w * 0.58, top_y), pos2(right_x, top_y + h * 0.12)],
        stroke,
    );

    // Body
    let body = Rect::from_min_max(
        pos2(x + w * 0.20, y + h * 0.45),
        pos2(x + w * 0.80, y + h * 0.88),
    );
    painter.rect(
        body,
        CornerRadius::same(2),
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34),
        stroke,
        StrokeKind::Inside,
    );
    painter.circle_filled(pos2(x + w * 0.50, y + h * 0.66), (w * 0.08).max(1.2), color);
}

/// Vector thumbtack/pin icon.
pub fn draw_pin_icon(painter: &Painter, rect: Rect, color: Color32, filled: bool) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.3), color);

    let head = vec![
        pos2(x + w * 0.32, y + h * 0.16),
        pos2(x + w * 0.68, y + h * 0.16),
        pos2(x + w * 0.62, y + h * 0.46),
        pos2(x + w * 0.78, y + h * 0.58),
        pos2(x + w * 0.22, y + h * 0.58),
        pos2(x + w * 0.38, y + h * 0.46),
    ];
    let fill = if filled {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 150)
    } else {
        Color32::TRANSPARENT
    };
    painter.add(Shape::convex_polygon(head, fill, stroke));
    painter.line_segment(
        [
            pos2(x + w * 0.50, y + h * 0.58),
            pos2(x + w * 0.50, y + h * 0.90),
        ],
        stroke,
    );
}

/// Vector checkmark icon.
pub fn draw_check_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.13).max(1.6), color);
    let p1 = pos2(x + w * 0.18, y + h * 0.53);
    let p2 = pos2(x + w * 0.42, y + h * 0.76);
    let p3 = pos2(x + w * 0.84, y + h * 0.26);
    painter.line_segment([p1, p2], stroke);
    painter.line_segment([p2, p3], stroke);
}

/// Vector magnifying glass search icon.
pub fn draw_search_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.11).max(1.5), color);
    let center = pos2(x + w * 0.43, y + h * 0.43);
    let radius = w * 0.27;
    painter.circle_stroke(center, radius, stroke);
    painter.line_segment(
        [
            pos2(x + w * 0.63, y + h * 0.63),
            pos2(x + w * 0.86, y + h * 0.86),
        ],
        stroke,
    );
}

/// Vector OCR scanner corner brackets + scan line icon.
pub fn draw_ocr_frame_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.4), color);
    let arm = w * 0.22;
    let pad = w * 0.12;

    let tl = pos2(x + pad, y + pad);
    let tr = pos2(x + w - pad, y + pad);
    let bl = pos2(x + pad, y + h - pad);
    let br = pos2(x + w - pad, y + h - pad);

    painter.line_segment([tl, pos2(tl.x + arm, tl.y)], stroke);
    painter.line_segment([tl, pos2(tl.x, tl.y + arm)], stroke);
    painter.line_segment([tr, pos2(tr.x - arm, tr.y)], stroke);
    painter.line_segment([tr, pos2(tr.x, tr.y + arm)], stroke);
    painter.line_segment([bl, pos2(bl.x + arm, bl.y)], stroke);
    painter.line_segment([bl, pos2(bl.x, bl.y - arm)], stroke);
    painter.line_segment([br, pos2(br.x - arm, br.y)], stroke);
    painter.line_segment([br, pos2(br.x, br.y - arm)], stroke);

    // Center OCR text line
    painter.line_segment(
        [
            pos2(x + w * 0.28, y + h * 0.50),
            pos2(x + w * 0.72, y + h * 0.50),
        ],
        stroke,
    );
}

/// Vector incognito / eye-slash icon.
pub fn draw_incognito_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.4), color);

    let left = pos2(x + w * 0.12, y + h * 0.50);
    let top = pos2(x + w * 0.50, y + h * 0.24);
    let right = pos2(x + w * 0.88, y + h * 0.50);
    let bottom = pos2(x + w * 0.50, y + h * 0.76);

    painter.line_segment([left, top], stroke);
    painter.line_segment([top, right], stroke);
    painter.line_segment([right, bottom], stroke);
    painter.line_segment([bottom, left], stroke);
    painter.circle_stroke(pos2(x + w * 0.50, y + h * 0.50), w * 0.12, stroke);

    // Privacy slash
    painter.line_segment(
        [
            pos2(x + w * 0.20, y + h * 0.82),
            pos2(x + w * 0.80, y + h * 0.18),
        ],
        Stroke::new((w * 0.11).max(1.5), color),
    );
}

/// Vector lightning bolt icon for `<10 ms` Panic Wipe.
pub fn draw_bolt_wipe_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.11).max(1.4), color);

    let pts: [Pos2; 6] = [
        pos2(x + w * 0.58, y + h * 0.10),
        pos2(x + w * 0.24, y + h * 0.54),
        pos2(x + w * 0.50, y + h * 0.54),
        pos2(x + w * 0.40, y + h * 0.90),
        pos2(x + w * 0.76, y + h * 0.44),
        pos2(x + w * 0.50, y + h * 0.44),
    ];
    for pair in pts.windows(2) {
        painter.line_segment([pair[0], pair[1]], stroke);
    }
    painter.line_segment([pts[5], pts[0]], stroke);
}

/// Vector warning triangle icon for Secret-Shield alerts.
pub fn draw_warning_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.4), color);

    let tri = vec![
        pos2(x + w * 0.50, y + h * 0.12),
        pos2(x + w * 0.88, y + h * 0.84),
        pos2(x + w * 0.12, y + h * 0.84),
    ];
    painter.add(Shape::convex_polygon(
        tri,
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30),
        stroke,
    ));
    painter.line_segment(
        [
            pos2(x + w * 0.50, y + h * 0.36),
            pos2(x + w * 0.50, y + h * 0.62),
        ],
        stroke,
    );
    painter.circle_filled(pos2(x + w * 0.50, y + h * 0.74), (w * 0.06).max(1.2), color);
}

/// Vector globe icon for English / Arabic toggle.
pub fn draw_globe_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let c = rect.center();
    let r = w.min(h) * 0.38;
    let stroke = Stroke::new((w * 0.09).max(1.2), color);

    painter.circle_stroke(c, r, stroke);
    painter.line_segment([pos2(c.x - r, c.y), pos2(c.x + r, c.y)], stroke);
    painter.line_segment([pos2(c.x, c.y - r), pos2(c.x, c.y + r)], stroke);
}

/// Vector link chain icon.
pub fn draw_link_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.10).max(1.3), color);

    let left = Rect::from_min_max(
        pos2(x + w * 0.12, y + h * 0.34),
        pos2(x + w * 0.54, y + h * 0.66),
    );
    let right = Rect::from_min_max(
        pos2(x + w * 0.46, y + h * 0.34),
        pos2(x + w * 0.88, y + h * 0.66),
    );
    painter.rect_stroke(left, CornerRadius::same(4), stroke, StrokeKind::Inside);
    painter.rect_stroke(right, CornerRadius::same(4), stroke, StrokeKind::Inside);
}

/// Vector trash bin icon.
pub fn draw_trash_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.095).max(1.3), color);

    painter.line_segment(
        [
            pos2(x + w * 0.18, y + h * 0.26),
            pos2(x + w * 0.82, y + h * 0.26),
        ],
        stroke,
    );
    painter.line_segment(
        [
            pos2(x + w * 0.38, y + h * 0.16),
            pos2(x + w * 0.62, y + h * 0.16),
        ],
        stroke,
    );
    let body = Rect::from_min_max(
        pos2(x + w * 0.26, y + h * 0.28),
        pos2(x + w * 0.74, y + h * 0.86),
    );
    painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
    painter.line_segment(
        [
            pos2(x + w * 0.42, y + h * 0.42),
            pos2(x + w * 0.42, y + h * 0.74),
        ],
        stroke,
    );
    painter.line_segment(
        [
            pos2(x + w * 0.58, y + h * 0.42),
            pos2(x + w * 0.58, y + h * 0.74),
        ],
        stroke,
    );
}

/// Vector sun icon for Light theme toggle.
pub fn draw_sun_icon(painter: &Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.22;
    let inner = rect.width().min(rect.height()) * 0.34;
    let outer = rect.width().min(rect.height()) * 0.46;
    let stroke = Stroke::new((rect.width() * 0.095).max(1.2), color);

    painter.circle_stroke(c, r, stroke);
    for step in 0..8 {
        let angle = (step as f32) * std::f32::consts::FRAC_PI_4;
        let (sin, cos) = angle.sin_cos();
        painter.line_segment(
            [
                pos2(c.x + cos * inner, c.y + sin * inner),
                pos2(c.x + cos * outer, c.y + sin * outer),
            ],
            stroke,
        );
    }
}

/// Vector crescent moon icon for Dark theme toggle.
pub fn draw_moon_icon(painter: &Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.36;
    let stroke = Stroke::new((rect.width() * 0.10).max(1.3), color);

    let pts: [Pos2; 7] = [
        pos2(c.x + r * 0.15, c.y - r * 0.92),
        pos2(c.x - r * 0.55, c.y - r * 0.65),
        pos2(c.x - r * 0.85, c.y),
        pos2(c.x - r * 0.55, c.y + r * 0.68),
        pos2(c.x + r * 0.18, c.y + r * 0.92),
        pos2(c.x + r * 0.82, c.y + r * 0.50),
        pos2(c.x + r * 0.22, c.y + r * 0.22),
    ];
    for pair in pts.windows(2) {
        painter.line_segment([pair[0], pair[1]], stroke);
    }
    painter.line_segment([pts[6], pos2(c.x + r * 0.05, c.y - r * 0.35)], stroke);
    painter.line_segment([pos2(c.x + r * 0.05, c.y - r * 0.35), pts[0]], stroke);
}

/// Vector shield-slash / exclusions icon.
pub fn draw_exclusions_icon(painter: &Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.38;
    let stroke = Stroke::new((rect.width() * 0.095).max(1.2), color);
    painter.circle_stroke(c, r, stroke);
    let d = r * 0.68;
    painter.line_segment([pos2(c.x - d, c.y + d), pos2(c.x + d, c.y - d)], stroke);
}

/// Vector crisp close (`×`) icon.
pub fn draw_close_icon(painter: &Painter, rect: Rect, color: Color32) {
    let w = rect.width();
    let h = rect.height();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new((w * 0.11).max(1.3), color);
    let pad = 0.24;
    painter.line_segment(
        [
            pos2(x + w * pad, y + h * pad),
            pos2(x + w * (1.0 - pad), y + h * (1.0 - pad)),
        ],
        stroke,
    );
    painter.line_segment(
        [
            pos2(x + w * (1.0 - pad), y + h * pad),
            pos2(x + w * pad, y + h * (1.0 - pad)),
        ],
        stroke,
    );
}

/// Vector info icon (`i` inside circle) for Security Posture details drawer.
pub fn draw_info_icon(painter: &Painter, rect: Rect, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.39;
    let stroke = Stroke::new((rect.width() * 0.095).max(1.2), color);
    painter.circle_stroke(c, r, stroke);
    painter.circle_filled(
        pos2(c.x, c.y - r * 0.36),
        (rect.width() * 0.065).max(1.1),
        color,
    );
    painter.line_segment(
        [pos2(c.x, c.y - r * 0.05), pos2(c.x, c.y + r * 0.48)],
        stroke,
    );
}
