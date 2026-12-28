"""Work out the price of a ferry ticket, in pence."""


def price(adults: int, children: int) -> int:
    if adults < 0 or children < 0:
        raise ValueError("a number of people cannot be negative")
    return adults * 1250 + children * 600
