"""Preview or publish the paid Snehal Jog collection without moving recordings.

Run with --apply to write only its folder metadata. Re-run to refresh membership
when new recordings are added. Student access and subscriptions are unchanged.
"""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import boto3
from botocore.config import Config
from dotenv import dotenv_values

from lecture_catalog import Catalog
from subscription_reconciliation import scan_fields

FOLDER_ID = 'prof-snehal-jog'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--exam', default='qjPZtz')
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    settings = dotenv_values(Path(__file__).with_name('.env'))
    resource = boto3.resource('dynamodb', region_name='us-east-1',
        aws_access_key_id=settings.get('AWS_ACCESS_KEY_ID'),
        aws_secret_access_key=settings.get('AWS_SECRET_ACCESS_KEY'),
        config=Config(connect_timeout=8, read_timeout=30, retries={'max_attempts':2}))
    table_name = settings.get('LECTURE_CATALOG_TABLE') or 'LectureCatalog'
    key = {'pk':f'EXAM#{args.exam}', 'sk':f'folders#{FOLDER_ID}'}

    def guard(model, params, **kwargs):
        if model.name in {'Scan','Query','GetItem','BatchGetItem'}:
            return
        if model.name == 'PutItem' and args.apply:
            body = json.loads(params['body'])
            if body['TableName'] == table_name and all(body['Item'].get(k) == {'S':v} for k,v in key.items()):
                return
        raise RuntimeError('Blocked operation '+model.name)

    resource.meta.client.meta.events.register('before-call.dynamodb.*',guard)
    catalog = Catalog(SimpleNamespace(dynamodb_resource=resource, LectureTable=resource.Table('Lecture'), ExamTable=resource.Table('Exam')))
    catalog.table = resource.Table(table_name)
    rows = scan_fields(catalog.db.LectureTable, ['lecture_id','exam_id','instructor_details','yt_link'])
    ids = sorted(r['lecture_id'] for r in rows if r.get('exam_id') == args.exam and r.get('yt_link')
        and (r.get('instructor_details') or {}).get('name','').strip().casefold() == 'snehal jog')
    if not ids:
        raise RuntimeError('No Snehal Jog recordings found')
    pointers = catalog.batch_items(table_name,[{'pk':f'LECTURE#{lid}','sk':'PLACEMENT'} for lid in ids])
    if {p['lecture_id'] for p in pointers if p.get('exam_id') == args.exam} != set(ids):
        raise RuntimeError('Each recording must have a canonical catalog placement')
    before = catalog.table.get_item(Key=key,ConsistentRead=True).get('Item')
    folder = dict(before or {}, **key, kind='folders',id=FOLDER_ID,exam_id=args.exam,
        name="Prof Snehal Jog's Lectures",description='Lectures by Prof Snehal Jog, organised by series, paper and unit. Paid access required.',
        icon='🎓',order=100,active=True,lecture_count=len(ids),collection_instructor='Snehal Jog',collection_lecture_ids=ids)
    report = {'created_at_ist':datetime.now(ZoneInfo('Asia/Kolkata')).isoformat(), 'apply':args.apply,
        'before':before, 'after':folder,'series_counts':dict(Counter(p['folder_id'] for p in pointers))}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2,default=str))
    if args.apply:
        options = {'Item':folder, 'ConditionExpression':'attribute_not_exists(pk)'}
        if before:
            options.update(ConditionExpression='#name = :name AND collection_lecture_ids = :ids',
                ExpressionAttributeNames={'#name':'name'},
                ExpressionAttributeValues={':name':before['name'],':ids':before['collection_lecture_ids']})
        catalog.table.put_item(**options)
        content = catalog.folder_content(args.exam,FOLDER_ID)
        if {r['lecture_id'] for r in content['lectures']} != set(ids):
            raise RuntimeError('Published collection verification failed')
        report['verified_lectures'] = len(content['lectures'])
        args.report.write_text(json.dumps(report,indent=2,default=str))
    print(json.dumps({k:v for k,v in report.items() if k not in ('before','after')},default=str))


if __name__ == '__main__':
    main()
