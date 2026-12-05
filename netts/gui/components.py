"""Reusable Flet components (Flet >= 1.0)."""
import flet as ft
import pandas as pd

FIELD_PADDING = ft.Padding.symmetric(horizontal=14, vertical=16)
MAX_CELL_WIDTH = 600
ROW_HEIGHT = 36


class Counter:
    """Integer stepper with +/- buttons and validated text entry. Add `.row` to a layout."""

    def __init__(self, label: str = "Port", value: int = 443, min_value: int = 1,
                 max_value: int = 65535):
        self.min_value, self.max_value, self.value = min_value, max_value, value
        self.field = ft.TextField(
            label=label, value=str(value), text_align=ft.TextAlign.RIGHT, width=110,
            content_padding=FIELD_PADDING, on_change=self._on_change,
        )
        self.row = ft.Row(
            [
                ft.IconButton(ft.Icons.REMOVE, on_click=lambda e: self._set(self.value - 1)),
                self.field,
                ft.IconButton(ft.Icons.ADD, on_click=lambda e: self._set(self.value + 1)),
            ],
            spacing=0, vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )

    def _set(self, v: int) -> None:
        self.value = max(self.min_value, min(self.max_value, v))
        self.field.value = str(self.value)
        self.field.update()

    def _on_change(self, e) -> None:
        try:
            self._set(int(self.field.value))
        except ValueError:
            self._set(self.value)


def _cell(value) -> ft.DataCell:
    """One line per cell, ellipsis + tooltip for long values, so a row is never taller than ROW_HEIGHT."""
    text = "" if pd.isna(value) else str(value).replace("\n", " ")
    width = max(24, min(MAX_CELL_WIDTH, len(text) * 8.4 + 10))
    return ft.DataCell(ft.Container(
        ft.Text(text, size=13, selectable=True, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS,
                tooltip=text if len(text) * 8.4 + 10 > MAX_CELL_WIDTH else None),
        width=width))


def df_to_table(df: pd.DataFrame, columns=None) -> ft.DataTable:
    """Render a DataFrame as a compact, bordered DataTable."""
    cols = [c for c in (columns or df.columns) if c in df.columns]
    return ft.DataTable(
        columns=[ft.DataColumn(ft.Text(c, weight=ft.FontWeight.BOLD, size=13)) for c in cols],
        rows=[ft.DataRow([_cell(v) for v in row]) for row in df[cols].astype(object).values],
        border=ft.Border.all(1, ft.Colors.OUTLINE), border_radius=8,
        vertical_lines=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
        horizontal_lines=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
        column_spacing=20, horizontal_margin=12,
        heading_row_height=38, data_row_min_height=ROW_HEIGHT, data_row_max_height=ROW_HEIGHT,
    )


class ResultPanel:
    """Scrollable results area: one titled table (or text block) per result, added as they arrive.

    `.view` already has expand=True so it fills the remaining tab height and scrolls instead of
    pushing the controls above it off screen. Everything added is also recorded in the report store.
    """

    def __init__(self, store=None, section: str = ""):
        self.store, self.section = store, section
        self.status = ft.Text("", italic=True, visible=False)
        self.view = ft.Column([self.status], scroll=ft.ScrollMode.AUTO, spacing=6, expand=True)

    def clear(self) -> None:
        self.view.controls[:] = [self.status]
        self.set_status("")

    def set_status(self, text: str) -> None:
        self.status.value, self.status.visible = text, bool(text)

    def add(self, title: str, data) -> None:
        """Show a DataFrame as a table, or a string as selectable text."""
        if self.store is not None:
            self.store.add(self.section, title, data)
        self.view.controls.append(ft.Text(title, weight=ft.FontWeight.BOLD, size=15))
        if isinstance(data, str):
            self.view.controls.append(ft.Text(data, selectable=True))
        elif data is None or data.empty:
            self.view.controls.append(ft.Text("No results."))
        else:  # horizontal scroll for wide tables; vertical scroll comes from the column
            self.view.controls.append(ft.Row([df_to_table(data)], scroll=ft.ScrollMode.AUTO))
        self.view.controls.append(ft.Container(height=6))

    def add_all(self, results: dict) -> None:
        for title, data in results.items():
            self.add(title, data)


def progress() -> tuple:
    """(bar, holder): a progress bar in a fixed-height holder so showing it never shifts the layout."""
    bar = ft.ProgressBar(visible=False)
    return bar, ft.Container(bar, height=4)


def text_field(label: str, helper: str = None, **kwargs) -> ft.TextField:
    """TextField with padding and a helper line that is allowed to wrap rather than be cut."""
    return ft.TextField(label=label, helper=helper, helper_max_lines=2, error_max_lines=2,
                        content_padding=FIELD_PADDING, **kwargs)
