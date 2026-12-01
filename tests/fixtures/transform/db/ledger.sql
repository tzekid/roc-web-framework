SELECT roc_transform('Normalize',
  'SELECT json_object(''id'',id,''value'',label) FROM item ORDER BY id',
  'UPDATE item SET label=json_extract(?1,''$.value'') WHERE id=json_extract(?1,''$.id'')');
