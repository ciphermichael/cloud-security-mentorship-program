"""Opening hours of the clinics, for the website."""

HOURS = {"monday": (9, 17), "tuesday": (9, 17), "wednesday": (9, 19), "sunday": None}


def text(day: str) -> str:
    hours = HOURS[day.lower()]
    return "closed" if hours is None else f"{hours[0]}:00 to {hours[1]}:00"
