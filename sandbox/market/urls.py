# -*- coding: utf-8 -*-
from django.urls import path

from . import views

urlpatterns = [
    path("health", views.health),
    path("api/products", views.product_list),
    path("api/products/<int:pid>", views.product_detail),
    path("api/products/<int:pid>/order", views.order),
]
