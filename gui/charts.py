from datetime import datetime, timezone

from PySide6.QtCharts import QCategoryAxis, QChart, QChartView, QLineSeries, QPieSeries, QValueAxis
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter

from gui.config import CHART_COLORS


class SecurityChart(QChartView):
    def __init__(self):
        super().__init__(QChart())
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setMinimumHeight(160)
        chart = self.chart()
        chart.setTheme(QChart.ChartTheme.ChartThemeDark)
        chart.setBackgroundBrush(QColor("#111827"))
        chart.setAnimationOptions(QChart.AnimationOption.NoAnimation)

    def reset_chart(self, title):
        chart = self.chart()
        chart.removeAllSeries()
        for axis in chart.axes():
            chart.removeAxis(axis)
            axis.deleteLater()
        chart.legend().hide()
        chart.setTitle(title)
        return chart

    def show_distribution(self, title, distribution):
        chart = self.reset_chart(title)
        counts = sorted(
            ((name, count) for name, count in distribution.items() if count > 0),
            key=lambda item: item[1], reverse=True
        )
        if not counts:
            chart.setTitle(f"{title} — No data")
            return

        if len(counts) > 10:
            counts = counts[:9] + [("Other", sum(count for _, count in counts[9:]))]
        series = QPieSeries()
        series.setHoleSize(0.45)
        for name, count in counts:
            item = series.append(f"{name}: {count}", count)
            item.setColor(QColor(CHART_COLORS.get(name.upper(), "#64748B")))
        chart.addSeries(series)
        chart.legend().setAlignment(Qt.AlignmentFlag.AlignRight)
        chart.legend().show()

    def show_trend(self, title, points):
        chart = self.reset_chart(title)
        if not points:
            chart.setTitle(f"{title} — No data")
            return

        series = QLineSeries()
        series.setColor(QColor("#60A5FA"))
        axis_x = QCategoryAxis()
        axis_x.setStartValue(-1)
        axis_x.setLabelsPosition(QCategoryAxis.AxisLabelsPosition.AxisLabelsPositionOnValue)
        for index, (timestamp, count) in enumerate(points):
            series.append(index, count)
            label = datetime.fromtimestamp(timestamp / 1000, timezone.utc).strftime("%d %b")
            axis_x.append(label, index)
        axis_x.setRange(-0.25, max(1, len(points) - 1) + 0.25)

        axis_y = QValueAxis()
        maximum = max(1, max(count for _, count in points))
        axis_y.setLabelFormat("%d")
        axis_y.setRange(0, maximum)
        axis_y.setTickCount(min(6, maximum + 1))

        chart.addSeries(series)
        chart.addAxis(axis_x, Qt.AlignmentFlag.AlignBottom)
        chart.addAxis(axis_y, Qt.AlignmentFlag.AlignLeft)
        series.attachAxis(axis_x)
        series.attachAxis(axis_y)
