from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("totp", "0027_index_personal_name_order")]
    operations = [
        migrations.AddField(
            model_name="totpentry",
            name="algorithm",
            field=models.CharField(default="SHA1", max_length=6, editable=False),
        ),
        migrations.AddField(
            model_name="totpentry",
            name="digits",
            field=models.PositiveSmallIntegerField(default=6, editable=False),
        ),
        migrations.AddField(
            model_name="totpentry",
            name="period",
            field=models.PositiveSmallIntegerField(default=30, editable=False),
        ),
    ]
